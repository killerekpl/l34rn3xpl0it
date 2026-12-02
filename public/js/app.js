/* L34RN3XPL0IT — sesja użytkownika i synchronizacja postępu z serwerem */
(async () => {
  'use strict';
  const st = document.getElementById('syncState');
  const esc = L3.esc;
  let me = null, online = true;
  try {
    const r = await fetch('/api/me', { credentials: 'same-origin', cache: 'no-store' });
    if (r.status === 401) { location.href = '/login'; return; }
    if (!r.ok) throw new Error('me');
    me = await r.json();
  } catch (e) { online = false; st.textContent = '□ tryb offline (postęp tylko w przeglądarce)'; }

  L3.me = me;
  if (me) {
    if (me.admin) { const n = L3.NAV.find(x => x.id === 'admin'); if (n) n.hidden = false; }
    document.getElementById('who').innerHTML = `<span>zalogowany: <b>${esc(me.username)}</b></span><button class="btn sm" id="logoutBtn">Wyloguj</button>`;
    document.getElementById('prompt').textContent = `${me.username}@l34rn3xpl0it:~$`;
    try {
      const p = await (await fetch('/api/progress', { credentials: 'same-origin', cache: 'no-store' })).json();
      const skin = L3.S.skin || 'matrix';
      Object.keys(L3.S).forEach(k => delete L3.S[k]);
      Object.assign(L3.S, L3.defaults(), { skin }, p.l3 || {});
      L3.fixS(); L3.save(); L3.applySkin();
      window.RopGym.load(p.rop);
      st.textContent = '■ postęp z konta';
    } catch (e) { st.textContent = '□ nie udało się pobrać postępu'; }
    document.getElementById('logoutBtn').addEventListener('click', async () => {
      await push(true);
      try { await fetch('/api/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}', credentials: 'same-origin' }); } catch (e) {}
      location.href = '/login';
    });
  }
  if (L3.syncBadges) L3.syncBadges(true); // odznaki zdobyte wcześniej — bez toastów
  L3.route();

  const snapshot = () => JSON.stringify({ l3: L3.S, rop: window.RopGym.dump(), summary: L3.summary ? L3.summary() : undefined });
  let last = snapshot();
  async function push(force) {
    if (!online || !me) return;
    const body = snapshot();
    if (body === last && !force) return;
    try {
      const r = await fetch('/api/progress', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body, credentials: 'same-origin', keepalive: body.length < 60000 });
      if (r.ok) { last = body; st.textContent = '■ zapisano'; }
      else if (r.status === 401) location.href = '/login';
      else if (r.status === 413) st.textContent = '□ postęp za duży do zapisu';
      else st.textContent = '□ błąd zapisu';
    } catch (e) { st.textContent = '□ brak połączenia, ponowię'; }
  }
  setInterval(push, 5000);
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') push(); });
})();
