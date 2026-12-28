/**
 * Domain links — load, save, add/remove link rows.
 */
import { api } from '../../../shared/api.js';
import { esc } from '../../../shared/escape.js';
import { _detailDomainId } from '../state.js';
import { msg } from '../util.js';

export async function loadDomainLinks() {
  if (!_detailDomainId) return;
  var { data } = await api(
    'GET',
    '/admin/api/v1/domains/' + encodeURIComponent(_detailDomainId),
  );
  var el = document.getElementById('domain-links-editor');
  if (!el) return;
  el.innerHTML = '';
  (data.links || []).forEach(function (link) {
    dmAddLinkRow(link.label, link.url);
  });
  if (!data.links || !data.links.length) {
    el.innerHTML = '<div class="empty">No links configured.</div>';
  }
}

export async function saveDomainLinks() {
  var links = collectDmLinks();
  var { status, data } = await api(
    'PUT',
    '/admin/api/v1/domains/' + encodeURIComponent(_detailDomainId),
    { links: links },
  );
  if (status < 300) msg('Links saved', true);
  else msg(data.error || 'Failed to save links', false);
}

export function dmAddLinkRow(label, url) {
  var container =
    document.getElementById('domain-links-editor') ||
    document.getElementById('dm-links');
  if (!container) return;
  var empty = container.querySelector('.empty');
  if (empty) empty.remove();
  var row = document.createElement('div');
  row.className = 'flex gap-2 mb-2 items-center';
  row.innerHTML =
    '<forgo-input class="flex-1" placeholder="Label" value="' +
    esc(label || '') +
    '"></forgo-input>' +
    '<forgo-input class="flex-1" placeholder="URL" value="' +
    esc(url || '') +
    '"></forgo-input>' +
    '<button class="btn-ghost btn-sm" type="button" data-action="dm-remove-link">&times;</button>';
  container.appendChild(row);
}

export function collectDmLinks() {
  var rows = document.querySelectorAll(
    '#domain-links-editor > .flex, #dm-links > .flex',
  );
  var links = [];
  rows.forEach(function (row) {
    var inputs = row.querySelectorAll('forgo-input');
    var label = inputs[0] ? inputs[0].value.trim() : '';
    var url = inputs[1] ? inputs[1].value.trim() : '';
    if (label && url) links.push({ label: label, url: url });
  });
  return links;
}
