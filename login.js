'use strict';
// Página de inicio de sesión: envía la contraseña a /api/login y, si es correcta, abre el panel.
(() => {
  const form = document.getElementById('login-form');
  const input = document.getElementById('password');
  const button = document.getElementById('login-submit');
  const error = document.getElementById('login-error');
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    error.textContent = '';
    if (!input.value) {
      error.textContent = 'Escribe la contraseña.';
      input.focus();
      return;
    }
    button.disabled = true;
    try {
      const r = await fetch('api/login', {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json', 'X-Observatorio': 'local' },
        body: JSON.stringify({ password: input.value }),
      });
      if (r.ok) {
        location.replace('./');
        return;
      }
      let message = 'No se pudo iniciar sesión.';
      try {
        message = (await r.json()).error || message;
      } catch {}
      error.textContent = message;
      input.select();
    } catch {
      error.textContent = 'No se pudo conectar con Observatorio.';
    } finally {
      button.disabled = false;
    }
  });
})();
