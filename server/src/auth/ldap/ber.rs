//! Small LDAPv3 subset (RFC 4511, RFC 4532). Definite lengths only.
//! Values are BER octets, never interpolated into textual LDAP filters.
use super::{Failure, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const BAD: Failure = Failure::Unavailable;
const WHO: &[u8] = b"1.3.6.1.4.1.4203.1.11.3";
const CHAIN: &[u8] = b"1.2.840.113556.1.4.1941";
const BIT_AND: &[u8] = b"1.2.840.113556.1.4.803";
/// Upper bound for one group preview. AD itself caps a page at 1000.
pub(super) const PREVIEW: usize = 200;

pub(super) fn field(tag: u8, value: &[u8]) -> Vec<u8> {
    let n = value.len();
    let mut out = vec![tag];
    if n < 128 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let size = (usize::BITS - n.leading_zeros()).div_ceil(8) as usize;
        out.push(0x80 | size as u8);
        out.extend_from_slice(&bytes[bytes.len() - size..]);
    }
    out.extend_from_slice(value);
    out
}

pub(super) fn message(id: u8, tag: u8, body: &[u8]) -> Vec<u8> {
    field(0x30, &[field(2, &[id]), field(tag, body)].concat())
}

fn extra(first: u8) -> Result<usize> {
    match first {
        0..=127 => Ok(0),
        0x81..=0x84 => Ok((first & 127) as usize),
        _ => Err(BAD),
    }
}

fn length(first: u8, bytes: &[u8]) -> Result<usize> {
    // AD also emits padded long-form lengths for short packets.
    let n = if bytes.is_empty() {
        first as usize
    } else {
        bytes.iter().fold(0usize, |v, b| (v << 8) | *b as usize)
    };
    if n > 65536 {
        return Err(BAD);
    }
    Ok(n)
}

pub(super) async fn receive(io: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    if io.read_u8().await? != 0x30 {
        return Err(BAD);
    }
    let first = io.read_u8().await?;
    let mut bytes = [0; 4];
    let len = &mut bytes[..extra(first)?];
    io.read_exact(len).await?;
    let mut body = vec![0; length(first, len)?];
    io.read_exact(&mut body).await?;
    Ok(body)
}

pub(super) fn take<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8]> {
    let [actual, first, rest @ ..] = *input else {
        return Err(BAD);
    };
    if *actual != tag {
        return Err(BAD);
    }
    let (size, rest) = rest.split_at_checked(extra(*first)?).ok_or(BAD)?;
    let (value, rest) = rest.split_at_checked(length(*first, size)?).ok_or(BAD)?;
    *input = rest;
    Ok(value)
}

fn end(rest: &[u8]) -> Result<()> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(BAD)
    }
}

pub(super) fn operation(mut frame: &[u8], id: u8) -> Result<(u8, &[u8])> {
    if take(&mut frame, 2)? != [id] {
        return Err(BAD);
    }
    let tag = *frame.first().ok_or(BAD)?;
    let body = take(&mut frame, tag)?;
    end(frame)?;
    Ok((tag, body))
}

fn result<'a>(frame: &'a [u8], id: u8, expected: u8) -> Result<&'a [u8]> {
    let (tag, mut body) = operation(frame, id)?;
    if tag != expected {
        return Err(BAD);
    }
    let code = take(&mut body, 10)?;
    take(&mut body, 4)?; // matchedDN
    take(&mut body, 4)?; // diagnosticMessage may contain sensitive data
    match code {
        [0] => Ok(body),
        [49] if expected == 0x61 => Err(Failure::Invalid),
        _ => Err(BAD),
    }
}

async fn send(io: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> Result<()> {
    io.write_all(packet).await?;
    io.flush().await?;
    Ok(())
}

pub(super) async fn bind(io: &mut (impl AsyncRead + AsyncWrite + Unpin), upn: &str, password: &str) -> Result<()> {
    let body = [
        field(2, &[3]),
        field(4, upn.as_bytes()),
        field(0x80, password.as_bytes()),
    ]
    .concat();
    send(io, &message(1, 0x60, &body)).await?;
    end(result(&receive(io).await?, 1, 0x61)?)
}

// AD can return the authenticated SID instead of DOMAIN\user. In that case
// constrain both group searches to this binary objectSid as well as the SAM name.
fn sid_bytes(sid: &str) -> Option<Vec<u8>> {
    let mut parts = sid.strip_prefix("S-1-")?.split('-');
    let authority = parts.next()?.parse::<u64>().ok()?;
    if authority >= 1 << 48 {
        return None;
    }
    let mut bytes = vec![1, 0];
    bytes.extend_from_slice(&authority.to_be_bytes()[2..]);
    for part in parts {
        if bytes[1] >= 15 {
            return None;
        }
        bytes.extend_from_slice(&part.parse::<u32>().ok()?.to_le_bytes());
        bytes[1] += 1;
    }
    (bytes[1] > 0).then_some(bytes)
}

pub(super) async fn identity(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    name: &str,
) -> Result<Option<Vec<u8>>> {
    send(io, &message(2, 0x77, &field(0x80, WHO))).await?;
    let frame = receive(io).await?;
    let mut body = result(&frame, 2, 0x78)?;
    if body.first() == Some(&0x8a) && take(&mut body, 0x8a)? != WHO {
        return Err(BAD);
    }
    let principal = std::str::from_utf8(take(&mut body, 0x8b)?)
        .map_err(|_| BAD)?
        .strip_prefix("u:")
        .ok_or(Failure::Invalid)?;
    end(body)?;
    if principal.to_lowercase() == name.to_lowercase() {
        return Ok(None);
    }
    sid_bytes(principal).map(Some).ok_or(Failure::Invalid)
}

fn equals(key: &[u8], value: &[u8]) -> Vec<u8> {
    field(0xa3, &[field(4, key), field(4, value)].concat())
}

fn rule(oid: &[u8], attribute: &[u8], value: &[u8]) -> Vec<u8> {
    field(0xa9, &[field(0x81, oid), field(0x82, attribute), field(0x83, value)].concat())
}

fn chain(group: &str) -> Vec<u8> {
    rule(CHAIN, b"memberOf", group.as_bytes())
}

// NOT (userAccountControl has ACCOUNTDISABLE), LDAP_MATCHING_RULE_BIT_AND.
fn enabled() -> Vec<u8> {
    field(0xa2, &rule(BIT_AND, b"userAccountControl", b"2"))
}

fn search(base: &str, scope: u8, size: u8, filter: &[u8], attribute: &[u8]) -> Vec<u8> {
    [
        field(4, base.as_bytes()),
        field(10, &[scope]),
        field(10, &[0]), // no alias dereference
        // INTEGER is signed: 128 and more need a leading zero octet.
        field(2, &if size < 128 { vec![size] } else { vec![0, size] }),
        field(2, &[5]),
        field(1, &[0]), // size, seconds, typesOnly
        filter.to_vec(),
        field(0x30, &field(4, attribute)),
    ]
    .concat()
}

// Result code of a SearchResultDone. Diagnostic text is never returned.
fn done(frame: &[u8], id: u8) -> Result<u8> {
    let (tag, mut body) = operation(frame, id)?;
    if tag != 0x65 {
        return Err(BAD);
    }
    match take(&mut body, 10)? {
        [code] => Ok(*code),
        _ => Err(BAD),
    }
}

pub(super) async fn member(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    id: u8,
    base: &str,
    sam: &str,
    sid: Option<&[u8]>,
    group: &str,
    active: bool,
) -> Result<bool> {
    let mut filters = equals(b"sAMAccountName", sam.as_bytes());
    if let Some(sid) = sid {
        filters.extend(equals(b"objectSid", sid));
    }
    filters.extend(chain(group));
    if active {
        filters.extend(enabled());
    }
    // Subtree, at most 2 entries, no attributes.
    let body = search(base, 2, 2, &field(0xa0, &filters), b"1.1");
    send(io, &message(id, 0x63, &body)).await?;
    let mut matched = false;
    for _ in 0..32 {
        let frame = receive(io).await?;
        let (tag, mut entry) = operation(&frame, id)?;
        match tag {
            0x64 if !matched => {
                if take(&mut entry, 4)?.is_empty() {
                    return Err(BAD);
                }
                take(&mut entry, 0x30)?;
                end(entry)?;
                matched = true;
            }
            0x73 => continue, // never follow referrals or send credentials elsewhere
            0x65 => {
                end(result(&frame, id, 0x65)?)?;
                return Ok(matched);
            }
            _ => return Err(BAD),
        }
    }
    Err(BAD)
}

/// Whether the object `dn` exists and is visible to the bound account.
pub(super) async fn exists(io: &mut (impl AsyncRead + AsyncWrite + Unpin), id: u8, dn: &str) -> Result<bool> {
    // Base scope, present(objectClass), no attributes.
    let body = search(dn, 0, 1, &field(0x87, b"objectClass"), b"1.1");
    send(io, &message(id, 0x63, &body)).await?;
    let mut found = false;
    for _ in 0..32 {
        let frame = receive(io).await?;
        match operation(&frame, id)?.0 {
            0x64 => found = true,
            0x73 => continue,
            0x65 => {
                return match done(&frame, id)? {
                    0 => Ok(found),
                    32 => Ok(false), // noSuchObject
                    _ => Err(BAD),
                };
            }
            _ => return Err(BAD),
        }
    }
    Err(BAD)
}

fn account_name(mut entry: &[u8]) -> Result<Option<String>> {
    take(&mut entry, 4)?;
    let mut attributes = take(&mut entry, 0x30)?;
    end(entry)?;
    while !attributes.is_empty() {
        let mut attribute = take(&mut attributes, 0x30)?;
        let kind = take(&mut attribute, 4)?;
        let mut values = take(&mut attribute, 0x31)?;
        if kind.eq_ignore_ascii_case(b"sAMAccountName") && !values.is_empty() {
            let value = std::str::from_utf8(take(&mut values, 4)?).map_err(|_| BAD)?;
            return Ok(Some(value.chars().filter(|c| !c.is_control()).take(128).collect()));
        }
    }
    Ok(None)
}

/// sAMAccountName of up to `PREVIEW` accounts in `group`, including nested
/// membership. The flag says the list was cut short.
pub(super) async fn members(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    id: u8,
    base: &str,
    group: &str,
) -> Result<(Vec<String>, bool)> {
    let filters = [equals(b"objectCategory", b"person"), chain(group)].concat();
    let body = search(base, 2, PREVIEW as u8, &field(0xa0, &filters), b"sAMAccountName");
    send(io, &message(id, 0x63, &body)).await?;
    let mut names = Vec::new();
    for _ in 0..PREVIEW + 64 {
        let frame = receive(io).await?;
        let (tag, entry) = operation(&frame, id)?;
        match tag {
            0x64 if names.len() < PREVIEW => names.extend(account_name(entry)?),
            0x64 => return Ok((names, true)),
            0x73 => continue,
            0x65 => {
                names.sort_by_key(|n| n.to_lowercase());
                return match done(&frame, id)? {
                    0 => Ok((names, false)),
                    4 => Ok((names, true)), // sizeLimitExceeded
                    _ => Err(BAD),
                };
            }
            _ => return Err(BAD),
        }
    }
    Err(BAD)
}
