/**
 * SSE (Server-Sent Events) — real-time updates for admin tables.
 */
import { _userCache, _detailUserId, resolveUsers } from './state.js';
import { msg } from './util.js';
import { updateOverview } from './overview.js';
import { refreshUserDetailSessions } from './users/user-detail.js';

let evtSource = null;

/**
 * Connect to the SSE endpoint.  Table references are passed in to avoid
 * circular imports — the orchestrator calls this after creating the tables.
 */
export function connectSSE(tables) {
  const { logsTable, usersTable, sessionsTable } = tables;

  if (evtSource) evtSource.close();
  evtSource = new EventSource('/admin/events');

  evtSource.addEventListener('audit', async function (e) {
    const evt = JSON.parse(e.data);
    if (
      evt.actor_id &&
      evt.actor_id.startsWith('usr_') &&
      !_userCache[evt.actor_id]
    ) {
      await resolveUsers([evt.actor_id]);
    }
    logsTable.applySSE([{ action: 'created', id: evt.seq, data: evt }]);
    if (evt.severity >= 1) {
      msg(evt.event + (evt.detail ? ' \u2014 ' + evt.detail : ''), false);
    }
  });

  evtSource.addEventListener('stats', (e) => {
    const data = JSON.parse(e.data);
    updateOverview(data);
  });

  evtSource.addEventListener('users', (e) => {
    if (e.data === 'reload') {
      usersTable.reload();
      return;
    }
    try {
      const payload = JSON.parse(e.data);
      usersTable.applySSE(payload.changes || []);
    } catch (err) {
      usersTable.reload();
    }
  });

  evtSource.addEventListener('sessions', (e) => {
    if (e.data === 'reload') {
      sessionsTable.reload();
      if (_detailUserId) refreshUserDetailSessions(_detailUserId);
      return;
    }
    try {
      const payload = JSON.parse(e.data);
      const changes = payload.changes || [];
      sessionsTable.applySSE(changes);
      if (_detailUserId) {
        const relevant = changes.some(
          (c) =>
            (c.data && c.data.user_id === _detailUserId) ||
            c.user_id === _detailUserId,
        );
        if (relevant) refreshUserDetailSessions(_detailUserId);
      }
    } catch (err) {
      sessionsTable.reload();
    }
  });

  evtSource.onerror = () => {
    /* Browser auto-reconnects EventSource after ~3s */
  };
}
