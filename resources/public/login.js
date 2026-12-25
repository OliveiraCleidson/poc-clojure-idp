document.addEventListener('input', event => {
  if (event.target instanceof HTMLInputElement && event.target.name === 'email') {
    event.target.setCustomValidity('');
  }
});

document.addEventListener('submit', async event => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || !form.matches('form[method="post"]')) return;
  event.preventDefault();
  const email = form.elements.namedItem('email');
  const normalizedEmail = email instanceof HTMLInputElement ? email.value.trim() : '';
  const localPart = normalizedEmail.split('@', 1)[0];
  if (email instanceof HTMLInputElement && (normalizedEmail.length > 254 || localPart.length > 64 || !/^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(normalizedEmail))) {
    email.setCustomValidity('Informe um e-mail válido.');
    email.reportValidity();
    return;
  }
  if (email instanceof HTMLInputElement) email.setCustomValidity('');
  try {
    const response = await fetch(form.action, {
      method: 'POST',
      body: new URLSearchParams(new FormData(form)),
      redirect: 'manual',
      credentials: 'same-origin',
    });
    if (response.type === 'opaqueredirect' || response.status === 0 || response.status === 303) {
      const destination = new URL(form.action);
      destination.pathname = destination.pathname.endsWith('/logout')
        ? destination.pathname.replace(/logout$/, 'login')
        : destination.pathname.replace(/login$/, 'session');
      window.location.assign(destination);
      return;
    }
    document.open();
    document.write(await response.text());
    document.close();
  } catch {
    const alert = document.createElement('p');
    alert.className = 'error';
    alert.setAttribute('role', 'alert');
    alert.textContent = 'O serviço está temporariamente indisponível.';
    document.querySelector('main')?.prepend(alert);
  }
});
