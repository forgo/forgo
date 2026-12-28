// components.js — thin shim over the vendored forgo-ui library.
//
// The component library now lives in vendor/forgo-ui (pinned via
// scripts/sync-forgo-ui.sh + vendor/forgo-ui/.forgo-ui-version). This file
// is the auth server's adapter: it loads the library's globals-free barrel
// (which registers every custom element) and then re-publishes the legacy
// window.* globals that account.js / admin.js still depend on. Keeping the
// globals here — not in the library — is what lets forgo-ui stay clean.

import {
  ForgoModal,
  ForgoConfirm,
  ForgoPrompt,
  ForgoToast,
  renderIcon,
  esc,
  position,
  autoUpdate,
  floatingParent,
  trapFocus,
} from './vendor/forgo-ui/src/index.js';

// Backward-compatible globals (consumed by admin.js, account.js).
window.forgoIcon = renderIcon;
window._forgoEsc = esc;
window.ForgoModal = ForgoModal;
window.ForgoConfirm = ForgoConfirm;
window.ForgoToast = ForgoToast;
window.ForgoPrompt = ForgoPrompt;
window._forgoTrapFocus = trapFocus;
window._forgoPosition = position;
window._forgoAutoUpdate = autoUpdate;
window._forgoDropdownParent = floatingParent;
