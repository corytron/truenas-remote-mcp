package passkey

import (
	"net/http"

	"github.com/corytron/truenas-remote-mcp/internal/web"
)

// pageHeaders mirrors the consent page's strict headers, plus a same-origin
// script and fetch allowance for the ceremony script (no inline script), and
// the same-origin stylesheet and images of the shared layout (design §3.5).
func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; "+web.CSPAssets+"; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
}

// Begin shows the sign-in page (or the first-passkey setup page while no
// credential exists). returnTo is carried to the ceremony, never trusted raw.
func (a *Authenticator) Begin(w http.ResponseWriter, r *http.Request, returnTo string) {
	mode := "login"
	if !a.HasCredential() {
		mode = "setup"
	}
	pageHeaders(w)
	w.WriteHeader(http.StatusUnauthorized)
	_ = a.cfg.Site.Render(w, "login", map[string]string{"Mode": mode, "ReturnTo": localPath(returnTo)}, true)
}

func (a *Authenticator) handleAddPage(w http.ResponseWriter, r *http.Request) {
	sess, ok := a.cfg.Sessions.Get(r)
	if !ok {
		a.Begin(w, r, "/login/add")
		return
	}
	pageHeaders(w)
	_ = a.cfg.Site.Render(w, "login", map[string]string{"Mode": "add", "ReturnTo": "/sessions", "CSRF": a.cfg.Sessions.CSRFToken(sess)}, true)
}

func (a *Authenticator) handleJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(passkeyJS))
}

// passkeyJS drives the ceremonies with the WebAuthn JSON helpers
// (parse*OptionsFromJSON, toJSON), available in current browsers.
const passkeyJS = `(() => {
const app = document.getElementById('app');
const mode = app.dataset.mode, back = app.dataset.return, csrf = app.dataset.csrf;
const status = document.getElementById('status');
const say = (m) => { status.textContent = m; };
// Setup link from the log's QR: /sessions#code=XXXX-XXXX-XXXX-XXXX. Only the
// exact code format is accepted, and the fragment is dropped at once, before
// any request, so it does not linger in the address bar or the back entry.
const frag = new URLSearchParams(location.hash.slice(1));
if (frag.has('code')) {
  // In every mode: an old QR link is wiped from the address bar too.
  history.replaceState(null, '', location.pathname + location.search);
}
if (mode === 'setup') {
  const c = frag.get('code');
  if (c && /^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$/.test(c)) {
    const input = document.getElementById('code');
    input.value = c;
    input.classList.add('filled');
    input.setAttribute('aria-describedby', 'code-hint-qr');
    document.getElementById('code-hint').hidden = true;
    document.getElementById('code-hint-qr').hidden = false;
    document.getElementById('aside-qr').hidden = true;
    document.getElementById('aside-next').hidden = false;
  }
}
const post = (url, body, extra) => fetch(url, {
  method: 'POST', credentials: 'same-origin', redirect: 'follow',
  headers: Object.assign({'Content-Type': 'application/json'}, extra || {}),
  body: JSON.stringify(body)
});
async function options(url, body, hdr) {
  const r = await post(url, body, hdr);
  if (!r.ok) throw new Error(await r.text());
  return [await r.json(), r.headers.get('X-Ceremony')];
}
async function assertion(optsUrl, body, hdr) {
  const [o, cid] = await options(optsUrl, body, hdr);
  const cred = await navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(o.publicKey)});
  return [cred.toJSON(), Object.assign({'X-Ceremony': cid}, hdr || {})];
}
async function register(optsUrl, optsBody, hdr) {
  const [o, cid] = await options(optsUrl, optsBody, hdr);
  const cred = await navigator.credentials.create({publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(o.publicKey)});
  const f = await post('/login/register/finish', cred.toJSON(), Object.assign({'X-Ceremony': cid}, hdr || {}));
  if (!f.ok) throw new Error(await f.text());
  location.assign((await f.json()).next);
}
async function login() {
  const [body, h] = await assertion('/login/options', {returnTo: back});
  const f = await post('/login/finish', body, h);
  if (!f.ok) throw new Error('sign-in failed');
  location.assign(f.url);
}
async function add() {
  const hdr = {'X-CSRF-Token': csrf};
  const [body, h] = await assertion('/login/reauth/options', {}, hdr);
  const f = await post('/login/reauth/finish', body, h);
  if (!f.ok) throw new Error(await f.text());
  await register('/login/add/options', {}, hdr);
}
document.getElementById('go').addEventListener('click', async () => {
  say('');
  try {
    if (mode === 'setup') await register('/login/register/options', {code: document.getElementById('code').value, returnTo: back});
    else if (mode === 'add') await add();
    else await login();
  } catch (e) { say(String(e.message || e)); }
});
})();
`
