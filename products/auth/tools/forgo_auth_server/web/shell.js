/* The frame of the account and admin pages: the elements that both use, and the
   menu, which moves into a drawer where there's no room beside the page. After
   a change to the imports: make ui-modules */
import '/static/ui/src/components/avatar/avatar.js';
import '/static/ui/src/components/badge/badge.js';
import '/static/ui/src/components/drawer/drawer.js';
import '/static/ui/src/components/icon-button/icon-button.js';
import '/static/ui/src/components/layout/layout.js';
import '/static/ui/src/components/menu/menu.js';
import '/static/ui/src/components/menu/menu-item.js';
import '/static/ui/src/components/nav/nav.js';
import '/static/ui/src/components/nav/nav-group.js';
import '/static/ui/src/components/skeleton/skeleton.js';

const menu = document.getElementById('menu');
const side = menu.parentElement;
const drawer = document.getElementById('menu-drawer');
const layout = document.querySelector('forgo-layout');
const narrow = matchMedia('(max-width: 800px)');

function place() {
  if (!narrow.matches) drawer.hide();
  (narrow.matches ? drawer : side).append(menu);
  if (narrow.matches) side.remove();
  else layout.prepend(side);
}
place();
narrow.addEventListener('change', place);
menu.addEventListener('click', (e) => { if (e.target.closest('a')) drawer.hide(); });

document.querySelector('[data-theme-toggle]').addEventListener('click', () => forgoTheme.toggle());
document.getElementById('sign-out').addEventListener('click', () => {
  document.getElementById('sign-out-form').requestSubmit();
});
