/**
 * DataTable — reusable sortable/filterable/paginated table component.
 * Used by 7+ table instances across admin modules.
 */
import { esc } from '../../shared/escape.js';
import { loadedTabs } from './state.js';

export class DataTable {
  constructor(opts) {
    this.el =
      typeof opts.el === 'string' ? document.querySelector(opts.el) : opts.el;
    this.endpoint = opts.endpoint;
    this.dataKey = opts.dataKey;
    this.idKey = opts.idKey || 'id';
    this.columns = opts.columns;
    this.filters = opts.filters || [];
    this.actions = opts.actions || null;
    this.pageSize = opts.pageSize || 10;
    this.pageSizes = opts.pageSizes || [10, 25, 50, 100];
    this.defaultSort = opts.defaultSort || null;
    this.defaultSortDir = opts.defaultSortDir || 'asc';
    this.emptyMessage = opts.emptyMessage || 'No data.';
    this.loadingMessage = opts.loadingMessage || 'Loading\u2026';
    this.onLoad = opts.onLoad || null;
    this.urlKey = opts.urlKey || '';
    this.selectable = opts.selectable || false;
    this.onSelectionChange = opts.onSelectionChange || null;
    this.bulkActions = opts.bulkActions || null;
    this.expandRow = opts.expandRow || null;

    this.data = [];
    this.total = 0;
    this.offset = 0;
    this.sort = this.defaultSort;
    this.sortDir = this.defaultSortDir;
    this.filterValues = {};
    this._loading = false;
    this._selected = new Set();
    this.tabKey = opts.tabKey || null;
    this.matchSSE = opts.matchSSE || null;
    this._stale = false;
    this._filterPopovers = new Map();
    this._filterModes = {};
    this.rowCache = new Map();
    this._pendingPatches = new Map();
    this._flushRaf = null;
    this._debounceTimer = null;
  }

  async load() {
    this._clearStale();
    if (!this._urlRestored) {
      this._urlRestored = true;
      this._syncFromUrl();
    }
    this._loading = true;
    this.render();
    const params = new URLSearchParams();
    params.set('offset', this.offset);
    params.set('limit', this.pageSize);
    if (this.sort) params.set('sort', this.sort);
    params.set('dir', this.sortDir);
    for (const [k, v] of Object.entries(this.filterValues)) {
      if (v !== '' && v !== null && v !== undefined) {
        params.set(k, v);
      }
    }
    try {
      const { api } = await import('../../shared/api.js');
      const { data } = await api(
        'GET',
        this.endpoint + '?' + params.toString(),
      );
      this.data = data[this.dataKey] || [];
      this.total = data.total !== undefined ? data.total : this.data.length;
      this.rowCache.clear();
      this._loading = false;
      this.render();
      this._syncToUrl();
      if (this.onLoad) this.onLoad(this.data);
    } catch (e) {
      console.error('DataTable load error:', e);
      this._loading = false;
      this.render();
    }
  }

  render() {
    this._closeAllFilterPopovers();
    if (!this._contentEl) {
      if (this.filters.length) {
        this.el.innerHTML =
          '<div class="dt-filters"></div><div class="dt-content"></div>';
        this._filtersEl = this.el.querySelector('.dt-filters');
        this._contentEl = this.el.querySelector('.dt-content');
        this._renderFilters();
      } else {
        this.el.innerHTML = '<div class="dt-content"></div>';
        this._contentEl = this.el.querySelector('.dt-content');
      }
    }

    const colCount =
      this.columns.length +
      (this.actions ? 1 : 0) +
      (this.selectable ? 1 : 0) +
      (this.expandRow ? 1 : 0);

    let html = '';
    if (this.selectable && this._selected.size > 0) {
      html += '<div class="dt-selection-bar">';
      html +=
        '<span class="dt-selection-count">' +
        this._selected.size +
        ' selected</span>';
      if (this.bulkActions) html += this.bulkActions(this._selected);
      html +=
        '<button class="btn-ghost btn-sm dt-selection-clear">Clear</button>';
      html += '</div>';
    }

    html += '<div class="table-wrap"><table role="grid"><tr role="row">';
    if (this.expandRow) {
      html += '<th class="dt-expand-col"></th>';
    }
    if (this.selectable) {
      const pageIds = this.data.map((d) => d[this.idKey]);
      const allChecked =
        pageIds.length > 0 && pageIds.every((id) => this._selected.has(id));
      const someChecked =
        !allChecked && pageIds.some((id) => this._selected.has(id));
      html +=
        '<th role="columnheader" class="dt-select-col"><forgo-checkbox class="dt-select-all"' +
        (allChecked ? ' checked' : '') +
        (someChecked || (this._selected.size > 0 && !allChecked)
          ? ' indeterminate'
          : '') +
        '></forgo-checkbox></th>';
    }
    for (const col of this.columns) {
      const pk = col.filter ? col.filter.paramKey || col.key : null;
      const hasActive =
        pk &&
        this.filterValues[pk] !== undefined &&
        this.filterValues[pk] !== '' &&
        this.filterValues[pk] !== null;
      const sk = col.sortKey || col.key;
      html +=
        '<th role="columnheader"' +
        (col.sortable
          ? ' class="dt-sortable" data-sort="' + esc(sk) + '"'
          : '') +
        '>';
      html += '<span class="dt-th-label">' + (col.labelHtml || esc(col.label));
      if (col.sortable && this.sort === sk)
        html += this.sortDir === 'asc' ? ' \u2191' : ' \u2193';
      html += '</span>';
      if (col.filter) {
        html +=
          '<button class="dt-col-filter-btn' +
          (hasActive ? ' active' : '') +
          '" data-filter-key="' +
          esc(pk) +
          '" title="Filter ' +
          esc(col.label) +
          '">' +
          forgoIcon('filter') +
          '</button>';
      }
      html += '</th>';
    }
    if (this.actions) html += '<th role="columnheader">Actions</th>';
    html += '</tr>';

    if (this._loading) {
      for (let i = 0; i < this.pageSize; i++) {
        html += '<tr class="dt-skeleton-row">';
        for (let j = 0; j < colCount; j++)
          html += '<td><div class="dt-skeleton"></div></td>';
        html += '</tr>';
      }
    } else if (this.data.length === 0) {
      html +=
        '<tr><td colspan="' +
        colCount +
        '" class="dt-empty">' +
        esc(this.emptyMessage) +
        '</td></tr>';
    } else {
      for (const item of this.data) html += this.renderRow(item);
    }
    html += '</table></div>';

    if (!this._loading || this.total > 0) {
      const totalPages = Math.max(1, Math.ceil(this.total / this.pageSize));
      const currentPage = Math.floor(this.offset / this.pageSize) + 1;
      html += '<div class="dt-pagination">';
      if (totalPages > 1) {
        html +=
          '<button class="btn-ghost dt-page-prev"' +
          (currentPage <= 1 ? ' disabled' : '') +
          '>&laquo; Prev</button>';
      }
      html +=
        '<span class="dt-page-info">Page ' +
        currentPage +
        ' of ' +
        totalPages +
        ' (' +
        this.total +
        ' total)</span>';
      if (totalPages > 1) {
        html +=
          '<button class="btn-ghost dt-page-next"' +
          (currentPage >= totalPages ? ' disabled' : '') +
          '>Next &raquo;</button>';
      }
      html +=
        '<forgo-select class="dt-page-size" search="false" value="' +
        this.pageSize +
        '">';
      for (const sz of this.pageSizes) {
        html += '<option value="' + sz + '">' + sz + ' / page</option>';
      }
      html += '</forgo-select>';
      html += '</div>';
    }

    this._contentEl.innerHTML = html;
    this._bindContentEvents();
  }

  _renderFilters() {
    this._filtersEl.innerHTML = '';
    for (const f of this.filters) {
      if (f.type === 'text') {
        const el = document.createElement('forgo-input');
        el.setAttribute('placeholder', f.placeholder || 'Search...');
        if (this.filterValues[f.key])
          el.setAttribute('value', this.filterValues[f.key]);
        el.dataset.key = f.key;
        el.className = 'dt-search';
        el.addEventListener('input', () => this.setFilter(f.key, el.value));
        this._filtersEl.appendChild(el);
      } else if (f.type === 'select') {
        const el = document.createElement('forgo-select');
        el.setAttribute(
          'placeholder',
          f.options[0] ? f.options[0].label : 'All',
        );
        if (this.filterValues[f.key])
          el.setAttribute('value', this.filterValues[f.key]);
        el.dataset.key = f.key;
        el.className = 'dt-select';
        this._filtersEl.appendChild(el);
        requestAnimationFrame(() => {
          el.setOptions(
            f.options.map((o) => ({ value: String(o.value), label: o.label })),
          );
          if (this.filterValues[f.key])
            el.value = String(this.filterValues[f.key]);
          el.addEventListener('change', () =>
            this.setFilter(f.key, el.value, true),
          );
        });
      }
    }
  }

  renderRow(item) {
    const id = item[this.idKey];
    const key = JSON.stringify(item);
    this.rowCache.set(id, key);
    let html = '<tr role="row" data-id="' + esc(String(id)) + '">';
    if (this.expandRow) {
      html +=
        '<td role="gridcell" class="dt-expand-col"><button class="dt-expand-btn" data-action="dt-expand" data-id="' +
        esc(String(id)) +
        '" aria-label="Expand"><forgo-icon name="chevron-down" data-size="sm"></forgo-icon></button></td>';
    }
    if (this.selectable) {
      html +=
        '<td role="gridcell" class="dt-select-col"><forgo-checkbox class="dt-row-select" data-id="' +
        esc(String(id)) +
        '"' +
        (this._selected.has(id) ? ' checked' : '') +
        '></forgo-checkbox></td>';
    }
    for (const col of this.columns) {
      html +=
        '<td role="gridcell">' +
        (col.render ? col.render(item) : esc(String(item[col.key] ?? ''))) +
        '</td>';
    }
    if (this.actions)
      html +=
        '<td role="gridcell" class="dt-actions">' +
        this.actions(item) +
        '</td>';
    html += '</tr>';
    return html;
  }

  patchRow(item) {
    const id = item[this.idKey];
    const key = JSON.stringify(item);
    if (this.rowCache.get(id) === key) return;
    this.rowCache.set(id, key);
    this._pendingPatches.set(id, item);
    this._scheduleFlush();
  }

  removeRow(id) {
    const tr = this.el.querySelector('tr[data-id="' + id + '"]');
    if (tr) tr.remove();
    this.rowCache.delete(id);
    this.data = this.data.filter((d) => d[this.idKey] !== id);
    this.total = Math.max(0, this.total - 1);
    const info = this.el.querySelector('.dt-page-info');
    if (info) {
      const totalPages = Math.max(1, Math.ceil(this.total / this.pageSize));
      const currentPage = Math.floor(this.offset / this.pageSize) + 1;
      info.textContent =
        'Page ' +
        currentPage +
        ' of ' +
        totalPages +
        ' (' +
        this.total +
        ' total)';
    }
  }

  addRow(item) {
    const id = item[this.idKey];
    if (this.offset !== 0) return;
    if (this.rowCache.has(id)) {
      this.patchRow(item);
      return;
    }
    const table = this.el.querySelector('table');
    if (!table) return;
    const tbody = table.querySelector('tbody') || table;
    const firstRow = tbody.querySelector('tr[data-id]');
    const temp = document.createElement('tbody');
    temp.innerHTML = this.renderRow(item);
    const newTr = temp.firstChild;
    newTr.classList.add('sse-new');
    if (firstRow) {
      firstRow.parentNode.insertBefore(newTr, firstRow);
    } else {
      tbody.appendChild(newTr);
    }
    this.data.unshift(item);
    this.total++;
  }

  applySSE(changes) {
    const table = this.el.querySelector('table');
    for (const c of changes) {
      switch (c.action) {
        case 'deleted':
          if (table) this.removeRow(c.id);
          else this.total = Math.max(0, this.total - 1);
          this._updatePaginationDisplay();
          break;
        case 'created':
          if (!table) {
            if (this.tabKey) loadedTabs[this.tabKey] = false;
            break;
          }
          if (this._hasActiveFilters() && !this._matchesFilters(c.data)) break;
          if (this._isDefaultView()) {
            this.addRow(c.data);
            this._updatePaginationDisplay();
          } else {
            this._markStale();
          }
          break;
        case 'updated':
          if (table && this.rowCache.has(c.data[this.idKey])) {
            this.patchRow(c.data);
          }
          break;
      }
    }
  }

  _hasActiveFilters() {
    for (const v of Object.values(this.filterValues)) {
      if (v !== '' && v !== null && v !== undefined && v !== '-1') return true;
    }
    return false;
  }

  _isDefaultView() {
    return (
      this.offset === 0 &&
      this.sort === this.defaultSort &&
      this.sortDir === this.defaultSortDir
    );
  }

  _matchesFilters(item) {
    if (this.matchSSE) return this.matchSSE(item, this.filterValues);
    return !this._hasActiveFilters();
  }

  _markStale() {
    if (this._stale) return;
    this._stale = true;
    if (this.tabKey && !this._isVisible()) {
      loadedTabs[this.tabKey] = false;
    } else {
      this._showStaleIndicator();
    }
  }

  _showStaleIndicator() {
    if (this.el.querySelector('.dt-stale')) return;
    const banner = document.createElement('div');
    banner.className = 'dt-stale';
    banner.textContent = 'New data available \u2014 click to refresh';
    banner.addEventListener('click', () => this.reload());
    const content = this._contentEl || this.el.querySelector('.dt-content');
    if (content) content.insertBefore(banner, content.firstChild);
  }

  _clearStale() {
    this._stale = false;
    const banner = this.el.querySelector('.dt-stale');
    if (banner) banner.remove();
  }

  _updatePaginationDisplay() {
    const info = this.el.querySelector('.dt-page-info');
    if (!info) return;
    const totalPages = Math.max(1, Math.ceil(this.total / this.pageSize));
    const currentPage = Math.floor(this.offset / this.pageSize) + 1;
    info.textContent =
      'Page ' +
      currentPage +
      ' of ' +
      totalPages +
      ' (' +
      this.total +
      ' total)';
    const prev = this.el.querySelector('.dt-page-prev');
    const next = this.el.querySelector('.dt-page-next');
    if (prev) prev.disabled = currentPage <= 1;
    if (next) next.disabled = currentPage >= totalPages;
  }

  _isVisible() {
    return this.el && this.el.offsetParent !== null;
  }

  reload() {
    this._clearStale();
    if (this.tabKey) loadedTabs[this.tabKey] = false;
    if (!this.tabKey || this._isVisible()) {
      if (this.tabKey) loadedTabs[this.tabKey] = true;
      this.load();
    }
  }

  /* ── Column filter popover methods ──────────────────────────────── */

  _openColumnFilter(paramKey, anchorBtn) {
    this._closeAllFilterPopovers();
    const col = this.columns.find(
      (c) => c.filter && (c.filter.paramKey || c.key) === paramKey,
    );
    if (!col) return;

    let panel = this._filterPopovers.get(paramKey);
    if (!panel) {
      panel = document.createElement('div');
      panel.className = 'dt-col-filter-panel';
      document.body.appendChild(panel);
      this._filterPopovers.set(paramKey, panel);
    }

    panel.innerHTML = this._buildFilterContent(paramKey, col.filter);
    panel.style.display = 'block';
    const pos = _forgoPosition(anchorBtn, panel, {
      placement: 'bottom-end',
      offset: 4,
    });
    panel.style.left = pos.x + 'px';
    panel.style.top = pos.y + 'px';
    panel._isOpen = true;
    panel._anchor = anchorBtn;
    anchorBtn.classList.add('open');
    this._bindFilterPanelEvents(panel, paramKey, col.filter);

    panel._outsideClick = (e) => {
      if (!panel.contains(e.target) && !anchorBtn.contains(e.target)) {
        this._closeFilterPopover(paramKey);
      }
    };
    setTimeout(
      () => document.addEventListener('click', panel._outsideClick),
      0,
    );
    panel._keydown = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        this._closeFilterPopover(paramKey);
      }
    };
    document.addEventListener('keydown', panel._keydown);
  }

  _buildFilterContent(paramKey, filterDef) {
    let html =
      '<div class="dt-cf-header">' +
      '<span class="dt-cf-title">Filter</span>' +
      '<button class="btn-ghost btn-sm dt-cf-clear">Clear</button>' +
      '</div><div class="dt-cf-body">';

    switch (filterDef.type) {
      case 'text':
        html +=
          '<input class="dt-cf-text" type="text" placeholder="' +
          esc(filterDef.placeholder || 'Type to filter...') +
          '" value="' +
          esc(this.filterValues[paramKey] || '') +
          '">';
        break;
      case 'multiselect': {
        const currentVal = this.filterValues[paramKey] || '';
        const selected = currentVal ? currentVal.split(',') : [];
        const mode = this._filterModes[paramKey] || 'or';
        html +=
          '<div class="dt-cf-mode"><span class="text-xs text-muted">Match:</span>' +
          '<forgo-segmented values="OR,AND" value="' +
          (mode === 'or' ? 'OR' : 'AND') +
          '"></forgo-segmented></div>';
        html += '<div class="dt-cf-options">';
        for (const opt of filterDef.options) {
          const checked = selected.includes(String(opt.value));
          html +=
            '<label class="dt-cf-option"><input type="checkbox" value="' +
            esc(String(opt.value)) +
            '"' +
            (checked ? ' checked' : '') +
            '> ' +
            esc(opt.label) +
            '</label>';
        }
        html += '</div>';
        break;
      }
      case 'select': {
        const curSel = this.filterValues[paramKey] || '';
        html += '<div class="dt-cf-options">';
        html +=
          '<label class="dt-cf-option"><input type="radio" name="dt-cf-' +
          esc(paramKey) +
          '" value=""' +
          (!curSel ? ' checked' : '') +
          '> All</label>';
        for (const opt of filterDef.options) {
          html +=
            '<label class="dt-cf-option"><input type="radio" name="dt-cf-' +
            esc(paramKey) +
            '" value="' +
            esc(String(opt.value)) +
            '"' +
            (curSel === String(opt.value) ? ' checked' : '') +
            '> ' +
            esc(opt.label) +
            '</label>';
        }
        html += '</div>';
        break;
      }
      case 'boolean': {
        const currentVal = this.filterValues[paramKey] || '';
        html += '<div class="dt-cf-options">';
        html +=
          '<label class="dt-cf-option"><input type="radio" name="dt-cf-' +
          esc(paramKey) +
          '" value=""' +
          (!currentVal ? ' checked' : '') +
          '> All</label>';
        html +=
          '<label class="dt-cf-option"><input type="radio" name="dt-cf-' +
          esc(paramKey) +
          '" value="1"' +
          (currentVal === '1' ? ' checked' : '') +
          '> ' +
          esc(filterDef.trueLabel || 'Yes') +
          '</label>';
        html +=
          '<label class="dt-cf-option"><input type="radio" name="dt-cf-' +
          esc(paramKey) +
          '" value="0"' +
          (currentVal === '0' ? ' checked' : '') +
          '> ' +
          esc(filterDef.falseLabel || 'No') +
          '</label>';
        html += '</div>';
        break;
      }
    }
    html += '</div>';
    return html;
  }

  _bindFilterPanelEvents(panel, paramKey, filterDef) {
    panel.querySelector('.dt-cf-clear').addEventListener('click', () => {
      delete this.filterValues[paramKey];
      delete this.filterValues[paramKey + '_mode'];
      this.offset = 0;
      this._closeFilterPopover(paramKey);
      this.load();
    });

    switch (filterDef.type) {
      case 'text': {
        const input = panel.querySelector('.dt-cf-text');
        input.focus();
        let timer;
        input.addEventListener('input', () => {
          clearTimeout(timer);
          timer = setTimeout(() => {
            this.filterValues[paramKey] = input.value;
            this.offset = 0;
            this.load();
          }, 300);
        });
        break;
      }
      case 'multiselect': {
        const checkboxes = panel.querySelectorAll('input[type="checkbox"]');
        const sw = panel.querySelector('forgo-segmented');
        const update = () => {
          const vals = [...checkboxes]
            .filter((c) => c.checked)
            .map((c) => c.value);
          const mode = sw ? (sw.value === 'AND' ? 'and' : 'or') : 'or';
          this._filterModes[paramKey] = mode;
          this.filterValues[paramKey] = vals.join(',');
          if (vals.length) this.filterValues[paramKey + '_mode'] = mode;
          else {
            delete this.filterValues[paramKey];
            delete this.filterValues[paramKey + '_mode'];
          }
          this.offset = 0;
          this.load();
        };
        checkboxes.forEach((cb) => cb.addEventListener('change', update));
        if (sw) sw.addEventListener('change', update);
        break;
      }
      case 'select':
      case 'boolean': {
        panel.querySelectorAll('input[type="radio"]').forEach((r) => {
          r.addEventListener('change', () => {
            if (r.value) this.filterValues[paramKey] = r.value;
            else delete this.filterValues[paramKey];
            this.offset = 0;
            this.load();
          });
        });
        break;
      }
    }
  }

  _closeFilterPopover(paramKey) {
    const panel = this._filterPopovers.get(paramKey);
    if (!panel || !panel._isOpen) return;
    panel.style.display = 'none';
    panel._isOpen = false;
    if (panel._anchor) panel._anchor.classList.remove('open');
    if (panel._outsideClick)
      document.removeEventListener('click', panel._outsideClick);
    if (panel._keydown) {
      document.removeEventListener('keydown', panel._keydown);
      panel._keydown = null;
    }
  }

  _closeAllFilterPopovers() {
    for (const [pk] of this._filterPopovers) {
      this._closeFilterPopover(pk);
    }
  }

  /* ── URL state sync ────────────────────────────────────────────── */

  _urlParam(name) {
    return this.urlKey ? this.urlKey + '_' + name : name;
  }

  _syncToUrl() {
    if (!this.urlKey) return;
    const url = new URL(location.href);
    const p = url.searchParams;
    const prefix = this.urlKey + '_';
    for (const k of [...p.keys()]) {
      if (k.startsWith(prefix)) p.delete(k);
    }
    if (this.offset > 0) p.set(this._urlParam('offset'), this.offset);
    if (this.pageSize !== (this.pageSizes[0] || 10))
      p.set(this._urlParam('limit'), this.pageSize);
    var sortChanged =
      this.sort !== this.defaultSort || this.sortDir !== this.defaultSortDir;
    if (sortChanged && this.sort) {
      p.set(this._urlParam('sort'), this.sort);
      p.set(this._urlParam('dir'), this.sortDir);
    }
    for (const [k, v] of Object.entries(this.filterValues)) {
      if (v !== '' && v !== null && v !== undefined)
        p.set(this._urlParam(k), v);
    }
    for (const [k, v] of Object.entries(this._filterModes)) {
      if (v && v !== 'or') p.set(this._urlParam(k + '_mode'), v);
    }
    const qs = p.toString();
    const newUrl = url.pathname + (qs ? '?' + qs : '');
    if (newUrl !== location.pathname + location.search)
      history.replaceState(history.state, '', newUrl);
  }

  _syncFromUrl() {
    if (!this.urlKey) return false;
    const p = new URLSearchParams(location.search);
    const prefix = this.urlKey + '_';
    let found = false;
    for (const [k] of p) {
      if (k.startsWith(prefix)) {
        found = true;
        break;
      }
    }
    if (!found) return false;
    const g = (name) => p.get(this._urlParam(name));
    if (g('offset')) this.offset = parseInt(g('offset')) || 0;
    if (g('limit')) this.pageSize = parseInt(g('limit')) || this.pageSize;
    if (g('sort')) this.sort = g('sort');
    if (g('dir')) this.sortDir = g('dir');
    const reserved = ['offset', 'limit', 'sort', 'dir'];
    for (const [k, v] of p) {
      if (!k.startsWith(prefix)) continue;
      const name = k.slice(prefix.length);
      if (reserved.includes(name)) continue;
      if (name.endsWith('_mode')) {
        this._filterModes[name.slice(0, -5)] = v;
      } else {
        this.filterValues[name] = v;
      }
    }
    return true;
  }

  setSort(col) {
    this._clearStale();
    if (this.sort === col) {
      this.sortDir = this.sortDir === 'asc' ? 'desc' : 'asc';
    } else {
      this.sort = col;
      this.sortDir = 'asc';
    }
    this.offset = 0;
    this.load();
  }

  setPageSize(size) {
    this.pageSize = size;
    this.offset = 0;
    this.load();
  }

  setFilter(key, val, immediate) {
    this._clearStale();
    this.filterValues[key] = val;
    this.offset = 0;
    clearTimeout(this._debounceTimer);
    if (immediate) {
      this.load();
      return;
    }
    this._debounceTimer = setTimeout(() => this.load(), 300);
  }

  _scheduleFlush() {
    if (this._flushRaf) return;
    this._flushRaf = requestAnimationFrame(() => {
      this._flushRaf = null;
      this._pendingPatches.forEach((item, id) => {
        const tr = this.el.querySelector('tr[data-id="' + id + '"]');
        if (tr) {
          const temp = document.createElement('tbody');
          temp.innerHTML = this.renderRow(item);
          tr.replaceWith(temp.firstChild);
        }
      });
      this._pendingPatches.clear();
    });
  }

  _bindContentEvents() {
    this._contentEl.querySelectorAll('.dt-sortable').forEach((th) => {
      th.addEventListener('click', (e) => {
        if (e.target.closest('.dt-col-filter-btn')) return;
        this.setSort(th.dataset.sort);
      });
    });

    this._contentEl.querySelectorAll('.dt-col-filter-btn').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const pk = btn.dataset.filterKey;
        const panel = this._filterPopovers.get(pk);
        if (panel && panel._isOpen) this._closeFilterPopover(pk);
        else this._openColumnFilter(pk, btn);
      });
    });

    const prev = this._contentEl.querySelector('.dt-page-prev');
    const next = this._contentEl.querySelector('.dt-page-next');
    if (prev)
      prev.addEventListener('click', () => {
        if (this.offset >= this.pageSize) {
          this.offset -= this.pageSize;
          this.load();
        }
      });
    if (next)
      next.addEventListener('click', () => {
        if (this.offset + this.pageSize < this.total) {
          this.offset += this.pageSize;
          this.load();
        }
      });

    const pageSel = this._contentEl.querySelector('.dt-page-size');
    if (pageSel)
      requestAnimationFrame(() => {
        pageSel.addEventListener('change', () => {
          this.setPageSize(parseInt(pageSel.value));
        });
      });

    if (this.selectable) {
      const selectAll = this._contentEl.querySelector('.dt-select-all');
      if (selectAll)
        selectAll.addEventListener('change', () => {
          if (selectAll.checked) {
            this.data.forEach((d) => this._selected.add(d[this.idKey]));
          } else {
            this.data.forEach((d) => this._selected.delete(d[this.idKey]));
          }
          this._syncSelectionUI();
        });
      this._contentEl.querySelectorAll('.dt-row-select').forEach((cb) => {
        cb.addEventListener('change', () => {
          const id = cb.dataset.id;
          if (cb.checked) this._selected.add(id);
          else this._selected.delete(id);
          this._syncSelectionUI();
        });
      });
      const clearBtn = this.el.querySelector('.dt-selection-clear');
      if (clearBtn)
        clearBtn.addEventListener('click', () => this.clearSelection());
    }
  }

  /* ── Selection methods ─────────────────────────────────────────── */

  _syncSelectionUI() {
    const selectAll = this._contentEl.querySelector('.dt-select-all');
    if (selectAll) {
      const pageIds = this.data.map((d) => d[this.idKey]);
      const allChecked =
        pageIds.length > 0 && pageIds.every((id) => this._selected.has(id));
      const someChecked =
        !allChecked &&
        (pageIds.some((id) => this._selected.has(id)) ||
          this._selected.size > 0);
      selectAll.checked = allChecked;
      selectAll.indeterminate = someChecked;
    }
    this.render();
    if (this.onSelectionChange) this.onSelectionChange(this._selected);
  }

  getSelection() {
    return [...this._selected];
  }

  clearSelection() {
    this._selected.clear();
    this.render();
    if (this.onSelectionChange) this.onSelectionChange(this._selected);
  }
}
