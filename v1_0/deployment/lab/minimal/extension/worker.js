// No page access, listeners for incoming messages, automatic sends or retries.
let busy = false;

chrome.action.onClicked.addListener(async () => {
  if (busy) return;
  busy = true;
  try {
    await chrome.action.setBadgeText({text: '...'});
    const [match] = chrome.runtime.getManifest().host_permissions;
    const origin = new URL(match).origin;
    if (origin === 'https://probe.example.org' || match !== origin + '/*' ||
        !origin.startsWith('https://') || origin.includes('*')) {
      await chrome.action.setBadgeText({text: 'CFG'});
      return;
    }
    const response = await fetch(origin + '/probe', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: '{"probe":1}',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(8000)
    });
    response.body?.cancel().catch(() => {});
    await chrome.action.setBadgeText({text: String(response.status)});
  } catch (error) {
    await chrome.action.setBadgeText({text: error.name === 'TimeoutError' ? 'TIME' : 'ERR'});
  } finally {
    busy = false;
  }
});

