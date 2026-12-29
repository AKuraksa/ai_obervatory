//! Account operations. Changing any account attribute revokes all its sessions.
use super::*;

#[derive(serde::Deserialize)]
pub(super) struct Edit {
    username: String,
    action: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    password: String,
}

fn valid_password(password: &str) -> bool {
    password.chars().count() >= 12 && password.len() <= 1024
}

async fn derive(password: String) -> std::result::Result<Password, StatusCode> {
    let permit = HASH_SLOTS.acquire().await.map_err(|_| ERROR)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Password::new(&password)
    })
    .await
    .map_err(|_| ERROR)?
    .map_err(|_| ERROR)
}

fn reject(message: &str) -> Response {
    let content = format!(
        r#"<h1>Účet se nepodařilo změnit</h1><p role="alert">{}</p><a href="/accounts">Zpět na účty</a>"#,
        crate::web::esc(message)
    );
    (
        StatusCode::BAD_REQUEST,
        Html(crate::web::layout("Správa účtů", "/settings", &content)),
    )
        .into_response()
}

pub(super) async fn edit(
    State(st): State<Shared>,
    Extension(actor): Extension<Actor>,
    Form(form): Form<Edit>,
) -> Response {
    let Edit {
        username,
        action,
        role,
        password,
    } = form;
    let plain = plain(&st);
    if !valid_name(&username) {
        return reject("Zadejte jméno do 128 bajtů bez dvojtečky, řídicích znaků a krajních mezer.");
    }
    if action == "add" && st.auth.directory().is_some() && username.contains(['\\', '@']) {
        return reject("Pro místní účet zvolte jméno bez domény.");
    }
    if matches!(action.as_str(), "add" | "role") && !matches!(role.as_str(), "admin" | "reader") {
        return reject("Vyberte roli.");
    }
    let replacement = if matches!(action.as_str(), "add" | "reset") {
        if !valid_password(&password) {
            return reject(pages::POLICY);
        }
        match derive(password).await {
            Ok(p) => Some(p),
            Err(status) => return status.into_response(),
        }
    } else {
        None
    };
    admin_write(&st,actor,move |tx,actor| {
        let account = tx.query_row("SELECT kind,role='admin' AND blocked=0 FROM accounts WHERE username=?1",
            [&username],|r| Ok((r.get::<_,String>(0)?,r.get::<_,bool>(1)?))).optional()?;
        if account.as_ref().is_some_and(|(kind,_)| kind=="ad") {
            return Ok(reject("Tento účet spravuje Active Directory."));
        }
        let existing = account.map(|(_,active)| active);
        if existing.is_some() && action=="add" { return Ok(reject("Toto jméno už existuje.")); }
        if existing.is_none() && action!="add" { return Ok(reject("Účet neexistuje.")); }
        if existing==Some(true) && (action=="block" || (action=="role" && role=="reader"))
            && tx.query_row("SELECT count(*) FROM accounts WHERE kind='local' AND role='admin' AND blocked=0",[],|r| r.get::<_,i64>(0))? <= 1 {
            return Ok(reject("Musí zůstat alespoň jeden aktivní místní správce."));
        }
        let event = match (action.as_str(),replacement) {
            ("add",Some(p)) => {
                tx.execute("INSERT INTO accounts(username,role,salt,iterations,password_hash,must_change) VALUES(?1,?2,?3,?4,?5,1)",
                    params![username,role,p.salt,p.iterations.get(),p.hash])?;
                if role=="admin" { "account.add.admin" } else { "account.add.reader" }
            }
            ("reset",Some(p)) => {
                tx.execute("UPDATE accounts SET salt=?2,iterations=?3,password_hash=?4,must_change=1 WHERE username=?1",
                    params![username,p.salt,p.iterations.get(),p.hash])?;
                "account.reset"
            }
            ("role",_) => {
                tx.execute("UPDATE accounts SET role=?2 WHERE username=?1",params![username,role])?;
                if role=="admin" { "account.role.admin" } else { "account.role.reader" }
            }
            ("block"|"unblock",_) => {
                tx.execute("UPDATE accounts SET blocked=?2 WHERE username=?1",params![username,action=="block"])?;
                if action=="block" { "account.block" } else { "account.unblock" }
            }
            _ => return Ok(reject("Neznámá změna.")),
        };
        if action!="add" { revoke(tx,&username)?; }
        actor.log(tx,event,&username)?;
        if actor.name==username { return Ok(redirect("/login","",plain)); }
        Ok(Redirect::to("/accounts").into_response())
    }).await
}

pub(super) fn revoke(tx: &Transaction, username: &str) -> Result<()> {
    tx.execute("UPDATE accounts SET revision=revision+1 WHERE username=?1", [username])?;
    tx.execute("DELETE FROM dashboard_sessions WHERE username=?1", [username])?;
    Ok(())
}

#[derive(serde::Deserialize)]
pub(super) struct Change {
    current: String,
    password: String,
    confirm: String,
}

pub(super) async fn password(
    State(st): State<Shared>,
    Extension(actor): Extension<Actor>,
    Form(form): Form<Change>,
) -> Response {
    let fail = |msg| (StatusCode::BAD_REQUEST, Html(pages::password(msg))).into_response();
    if !valid_password(&form.password) {
        return fail(pages::POLICY);
    }
    if form.password != form.confirm {
        return fail("Nová hesla se neshodují.");
    }
    if form.current == form.password {
        return fail("Zvolte jiné heslo než dosud.");
    }
    let login = Login {
        username: actor.name.clone(),
        password: form.current,
    };
    match authenticate(&st, actor.ip.clone(), login, Mode::Confirm).await {
        Ok(_) => {}
        Err(StatusCode::UNAUTHORIZED) => return fail("Současné heslo nesouhlasí."),
        Err(status) => return status.into_response(),
    }
    let plain = plain(&st);
    let p = match derive(form.password).await {
        Ok(p) => p,
        Err(status) => return status.into_response(),
    };
    write(&st, move |tx| {
        if !actor.current(tx)? {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        tx.execute(
            "UPDATE accounts SET salt=?2,iterations=?3,password_hash=?4,must_change=0 WHERE username=?1",
            params![actor.name, p.salt, p.iterations.get(), p.hash],
        )?;
        revoke(tx, &actor.name)?;
        actor.log(tx, "account.password", &actor.name)?;
        Ok(redirect("/login", "", plain))
    })
    .await
    .into_response()
}
