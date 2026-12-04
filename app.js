const $ = id => document.getElementById(id);

const b64uToBuf = s => {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '='.repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(bin, c => c.charCodeAt(0)).buffer;
};
const bufToB64u = b => btoa(String.fromCharCode(...new Uint8Array(b)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function show(text, ok = true) {
  const el = $('msg');
  el.textContent = text;
  el.className = 'alert alert-' + (ok ? 'success' : 'danger');
}

async function api(path, method = 'GET', body) {
  const r = await fetch(path, {
    method, headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  return { status: r.status, data };
}

// purpose: 'register' | 'login' | 'add_credential'
async function ceremony(purpose, userRef, enrollCode) {
  const c = await api('/api/v1/p70/passkey-challenges', 'POST',
    { purpose, user_ref: userRef, enroll_code: enrollCode || undefined });
  if (c.status !== 200) throw new Error(c.data.error || ('HTTP ' + c.status));

  const opts = c.data.public_options;
  opts.challenge = b64uToBuf(opts.challenge);
  let payload;

  if (purpose === 'login') {
    opts.allowCredentials = (opts.allowCredentials || []).map(x => ({ ...x, id: b64uToBuf(x.id) }));
    const cred = await navigator.credentials.get({ publicKey: opts });
    payload = {
      id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
      response: {
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        authenticatorData: bufToB64u(cred.response.authenticatorData),
        signature: bufToB64u(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null
      },
      clientExtensionResults: cred.getClientExtensionResults()
    };
  } else {
    opts.user.id = b64uToBuf(opts.user.id);
    opts.excludeCredentials = (opts.excludeCredentials || []).map(x => ({ ...x, id: b64uToBuf(x.id) }));
    const cred = await navigator.credentials.create({ publicKey: opts });
    payload = {
      id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
      response: {
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        attestationObject: bufToB64u(cred.response.attestationObject),
        transports: cred.response.getTransports ? cred.response.getTransports() : []
      },
      clientExtensionResults: cred.getClientExtensionResults()
    };
  }
  return api('/api/v1/p70/passkey-verifications', 'POST',
    { challenge_id: c.data.challenge_id, credential_response: payload });
}

async function run(purpose, okText) {
  try {
    const r = await ceremony(purpose, $('user').value.trim(), $('code').value.trim());
    if (r.status === 200 || r.status === 202) { show(okText(r.data)); await refresh(); }
    else show('Failed: ' + (r.data.error || r.status), false);
  } catch (e) { show('Error: ' + e.message, false); }
}

const onRegister = () => run('register', () => 'Passkey registered and logged in.');
const onLogin = () => run('login', d => 'Login ok. Risk flag: ' + d.risk_flag);

async function onAddKey() {
  try {
    const me = await api('/api/v1/p70/me');
    const r = await ceremony('add_credential', me.data.user_ref);
    if (r.status === 202) show('New passkey added. It is pending reviewer approval.');
    else show('Failed: ' + (r.data.error || r.status), false);
  } catch (e) { show('Error: ' + e.message, false); }
}

async function onRecovery() {
  const r = await api('/api/v1/p70/recovery-requests', 'POST',
    { user_ref: $('ruser').value.trim(), evidence: $('evidence').value });
  if (r.status === 202) show('Request received. A reviewer will contact you.');
  else show('Failed: ' + (r.data.error || r.status), false);
}

async function onLogout() { await api('/api/v1/p70/logout', 'POST'); await refresh(); }

async function refresh() {
  const me = await api('/api/v1/p70/me');
  const loggedIn = me.status === 200;
  $('guest').classList.toggle('d-none', loggedIn);
  $('home').classList.toggle('d-none', !loggedIn);
  if (!loggedIn) return;
  $('who').textContent = 'Logged in as ' + me.data.user_ref + ' (' + me.data.role + ')';
  $('risk').textContent = 'Session risk hint: ' + me.data.risk_flag +
    (me.data.risk_flag === 'review' ? ' (step-up needed: adding passkeys is blocked until a reviewer clears this session)' : '');
  const isRev = ['reviewer', 'admin'].includes(me.data.role);
  $('reviewerBox').classList.toggle('d-none', !isRev);
  $('adminBox').classList.toggle('d-none', me.data.role !== 'admin');
  if (isRev) loadQueue();
  if (me.data.role === 'admin') {
    const p = await api('/api/v1/p70/policy');
    $('thr').value = p.data.risk_threshold;
  }
}

async function loadQueue() {
  const r = await api('/api/v1/p70/review-queue');
  const box = $('queue');
  box.textContent = '';
  if (r.status !== 200) return;
  if (!r.data.items.length) { box.textContent = 'Nothing pending.'; return; }
  r.data.items.forEach(it => {
    const row = document.createElement('div');
    row.className = 'border rounded p-2 mb-2';
    const t = document.createElement('div');
    t.textContent = '[' + it.kind + '] ' + it.user_ref + ' - ' + it.detail;   // textContent = XSS safe
    row.appendChild(t);
    ['approve', 'reject'].forEach(d => {
      const b = document.createElement('button');
      b.className = 'btn btn-sm me-2 mt-1 ' + (d === 'approve' ? 'btn-success' : 'btn-danger');
      b.textContent = d;
      b.onclick = () => decide(it, d);
      row.appendChild(b);
    });
    box.appendChild(row);
  });
}

async function decide(it, decision) {
  const reason = prompt('Reason for ' + decision + '?');
  if (!reason) return;
  const r = await api('/api/v1/reviews', 'POST',
    { resource_id: it.resource_id, expected_version: it.version, decision, reason });
  if (r.status === 200)
    show(r.data.enroll_code
      ? 'Approved. Give this one-time enroll code to the user (not by chat/email you do not trust): ' + r.data.enroll_code
      : 'Decision saved.');
  else show('Failed: ' + (r.data.error || r.status), false);
  loadQueue();
}

async function saveThreshold() {
  const r = await api('/api/v1/p70/policy', 'PUT', { risk_threshold: parseFloat($('thr').value) });
  show(r.status === 200 ? 'Threshold saved.' : 'Invalid value.', r.status === 200);
}

refresh();
