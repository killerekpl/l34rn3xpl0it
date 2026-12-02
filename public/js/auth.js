/* L34RN3XPL0IT — logowanie i rejestracja */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  try { const s = JSON.parse(localStorage.getItem('l34rn.v1') || '{}').skin; if (s && s !== 'matrix') document.documentElement.dataset.skin = s; } catch (e) {}
  let mode = location.pathname === '/register' ? 'reg' : 'login';
  let cfg = { registration: true, invite: false };

  function setMode(m) {
    mode = m;
    const reg = m === 'reg';
    $('tabLogin').classList.toggle('on', !reg); $('tabReg').classList.toggle('on', reg);
    $('tabLogin').setAttribute('aria-selected', !reg); $('tabReg').setAttribute('aria-selected', reg);
    $('formTitle').textContent = reg ? '[01] Rejestracja' : '[01] Logowanie';
    $('submitBtn').textContent = reg ? '▶ utwórz konto' : '▶ zaloguj';
    $('cmdTxt').textContent = reg ? './register --new-user' : './login';
    document.querySelectorAll('.regonly').forEach(e => { e.hidden = !reg || (e.classList.contains('invite') && !cfg.invite); });
    $('password').autocomplete = reg ? 'new-password' : 'current-password';
    msg('');
    history.replaceState(null, '', reg ? '/register' : '/login');
  }
  function msg(t, ok) { $('msg').textContent = t; $('msg').classList.toggle('ok', !!ok); }

  $('tabLogin').addEventListener('click', () => setMode('login'));
  $('tabReg').addEventListener('click', () => {
    if (!cfg.registration) return msg('Rejestracja jest wyłączona przez administratora.');
    setMode('reg');
  });
  $('password').addEventListener('input', () => {
    if (mode !== 'reg') return;
    const p = $('password').value;
    let sc = Math.min(p.length, 16) / 16 * 60 + [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter(r => r.test(p)).length * 10;
    if (p.length < 10) sc = Math.min(sc, 30);
    $('pwBar').style.width = (sc / 100 * 120) + 'px';
    $('pwBar').style.background = sc < 40 ? 'var(--warn)' : sc < 75 ? 'var(--acc2)' : 'var(--acc)';
    $('pwTxt').textContent = p.length < 10 ? `${p.length}/10 znaków` : sc < 75 ? 'ok' : 'mocne';
  });

  $('authForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const username = $('username').value.trim(), password = $('password').value;
    if (!/^[A-Za-z0-9_.-]{3,24}$/.test(username)) return msg('Login: 3–24 znaki, litery, cyfry, _ . -');
    if (mode === 'reg') {
      if (password.length < 10) return msg('Hasło musi mieć co najmniej 10 znaków.');
      if (password !== $('password2').value) return msg('Hasła się różnią.');
    } else if (!password) return msg('Podaj hasło.');
    const btn = $('submitBtn'); btn.disabled = true; msg(mode === 'reg' ? 'tworzę konto…' : 'sprawdzam…', true);
    try {
      const body = { username, password };
      if (mode === 'reg' && cfg.invite) body.invite = $('invite').value.trim();
      const r = await fetch(mode === 'reg' ? '/api/register' : '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), credentials: 'same-origin' });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) { msg(j.error || 'Błąd ' + r.status); btn.disabled = false; return; }
      msg('ACCESS GRANTED', true);
      location.replace('/');
    } catch (e) { msg('Brak połączenia z serwerem.'); btn.disabled = false; }
  });

  fetch('/api/config', { cache: 'no-store' }).then(r => r.json()).then(c => {
    cfg = c;
    if (!c.registration) { $('tabReg').hidden = true; if (mode === 'reg') mode = 'login'; }
    setMode(mode);
  }).catch(() => setMode(mode));
  setMode(mode);
})();
