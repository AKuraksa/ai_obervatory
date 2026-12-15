const filters = document.querySelector('.filters');
filters?.addEventListener('change', () => filters.requestSubmit());
const hint = document.querySelector('.plot output');
for (const rect of document.querySelectorAll('.hit')) {
  const show = () => {
    hint.textContent = rect.getAttribute('aria-label');
    hint.hidden = false;
  };
  rect.addEventListener('pointerenter', show);
  rect.addEventListener('focus', show);
  rect.addEventListener('pointerleave', () => hint.hidden = true);
  rect.addEventListener('blur', () => hint.hidden = true);
}
