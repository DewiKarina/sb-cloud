// SB Cloud — queue processor: consumer worker delivery, batching max 10,
// retry max 3 with backoff 1s/2s/4s, then dead-letter queue.
const { db, uid, now } = require('./db');

const BACKOFF_MS = [1000, 2000, 4000];
const inFlight = new Set();

async function processQueue(queueId) {
  if (inFlight.has(queueId)) return;
  inFlight.add(queueId);
  try {
    const q = db.prepare('SELECT * FROM queues WHERE id=?').get(queueId);
    if (!q || !q.consumer_worker_id) return;
    const worker = db.prepare('SELECT * FROM workers WHERE id=?').get(q.consumer_worker_id);
    if (!worker || !worker.enabled) return;
    const batch = db.prepare(`SELECT * FROM queue_messages WHERE queue_id=? AND status='pending' AND next_attempt_at<=? ORDER BY created_at ASC LIMIT 10`)
      .all(queueId, now());
    if (!batch.length) return;
    const { runWorker, logWorker } = require('./worker-runtime');
    for (const msg of batch) {
      try {
        const result = await runWorker(worker, {
          method: 'POST',
          url: 'queue://' + q.name,
          headers: { 'Content-Type': 'application/json' },
          body: msg.body,
        }, 'queue');
        if (result.status >= 200 && result.status < 300) {
          db.prepare('DELETE FROM queue_messages WHERE id=?').run(msg.id);
        } else {
          throw new Error('consumer returned status ' + result.status);
        }
      } catch (e) {
        const attempts = msg.attempts + 1;
        if (attempts >= 3) {
          db.prepare('INSERT INTO dlq_messages (id,queue_id,body,attempts,reason,created_at) VALUES (?,?,?,?,?,?)')
            .run(uid(), queueId, msg.body, attempts, String(e.message || e).slice(0, 500), now());
          db.prepare('DELETE FROM queue_messages WHERE id=?').run(msg.id);
          logWorker(worker.id, 'error', 'queue message moved to DLQ after ' + attempts + ' attempts: ' + (e.message || e));
        } else {
          db.prepare('UPDATE queue_messages SET attempts=?, next_attempt_at=? WHERE id=?')
            .run(attempts, now() + BACKOFF_MS[attempts - 1], msg.id);
          setTimeout(() => processQueue(queueId), BACKOFF_MS[attempts - 1]);
        }
      }
    }
  } finally {
    inFlight.delete(queueId);
  }
}

// Periodic sweep so delayed retries get picked up even if the timer was lost.
setInterval(() => {
  try {
    const due = db.prepare(`SELECT DISTINCT queue_id FROM queue_messages WHERE status='pending' AND next_attempt_at<=?`).all(now());
    for (const row of due) processQueue(row.queue_id);
  } catch {}
}, 5000).unref();

module.exports = { processQueue };
