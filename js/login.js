(function () {
  'use strict';

  // Handle OAuth callback hash (#oauth_token=...)
  if (window.location.hash && window.location.hash.includes('oauth_token=')) {
    const hashParams = new URLSearchParams(window.location.hash.slice(1));
    const tok = hashParams.get('oauth_token');
    if (tok) {
      localStorage.setItem('ghee_token', tok);
      window.location.replace('dashboard.html');
      return;
    }
  }

  if (localStorage.getItem('ghee_token')) {
    window.location.replace('dashboard.html');
    return;
  }

  let mode = 'login';
  const form = document.getElementById('auth-form');
  const alertEl = document.getElementById('auth-alert');
  const emailField = document.getElementById('email-field');
  const totpField = document.getElementById('totp-field');
  const submitBtn = document.getElementById('auth-submit');

  function showAlert(msg, ok) {
    alertEl.hidden = false;
    alertEl.className = 'alert ' + (ok ? 'ok' : 'err');
    alertEl.textContent = msg;
  }

  // Show OAuth error if redirected back with ?error=...
  const qs = new URLSearchParams(window.location.search);
  if (qs.get('error')) {
    showAlert(qs.get('error'), false);
  }

  document.querySelectorAll('.auth-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      mode = tab.dataset.mode;
      document.querySelectorAll('.auth-tab').forEach((t) => t.classList.toggle('active', t === tab));
      emailField.hidden = mode !== 'register';
      totpField.hidden = true;
      submitBtn.textContent = mode === 'login' ? 'Sign In' : 'Create Account';
      alertEl.hidden = true;
    });
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    alertEl.hidden = true;
    const username = document.getElementById('username').value.trim();
    const email = document.getElementById('email').value.trim();
    const password = document.getElementById('password').value;
    const code = document.getElementById('totp').value.trim();

    submitBtn.disabled = true;
    try {
      const res = await fetch(`/api/auth/${mode}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, email, password, code }),
      });
      const data = await res.json();
      if (data.requires2fa) {
        totpField.hidden = false;
        showAlert('Enter your 6-digit 2FA authenticator code.', true);
        submitBtn.disabled = false;
        return;
      }
      if (!res.ok || !data.success) {
        showAlert(data.message || 'Authentication failed.', false);
        submitBtn.disabled = false;
        return;
      }
      localStorage.setItem('ghee_token', data.token);
      localStorage.setItem('ghee_user', JSON.stringify(data.user));
      window.location.replace('dashboard.html');
    } catch (err) {
      showAlert(err.message || 'Network error.', false);
      submitBtn.disabled = false;
    }
  });
})();
