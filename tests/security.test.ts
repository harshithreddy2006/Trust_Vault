import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { createApp } from '../src/server/app.ts';
import { createDatabase } from '../src/server/db.ts';

async function startTestServer() {
  const db = createDatabase({ sqlitePath: ':memory:' });
  await db.init();
  const app = createApp(db);
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  const address = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${address.port}`;
  return {
    db,
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
      await db.close();
    },
  };
}

async function registerUser(
  baseUrl: string,
  input: { name: string; email: string; password: string; role?: string }
) {
  const res = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  });
  const body = await res.json();
  return { status: res.status, body };
}

async function uploadFile(
  baseUrl: string,
  token: string,
  filename: string,
  content: string,
  title?: string
) {
  const form = new FormData();
  form.append('file', new Blob([content], { type: 'text/plain' }), filename);
  if (title) form.append('title', title);
  const res = await fetch(`${baseUrl}/api/documents`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: form,
  });
  const body = await res.json();
  return { status: res.status, body };
}

test('TrustVault Security Guarantees G1-G5 end-to-end suite', async (t) => {
  const { db, baseUrl, close } = await startTestServer();
  t.after(async () => {
    await close();
  });

  // Register Alice (owner), Bob (collaborator), Charlie (unprivileged stranger)
  // Attempt role escalation on registration by passing role: 'admin'
  const aliceReg = await registerUser(baseUrl, {
    name: 'Alice Owner',
    email: 'alice@example.com',
    password: 'Password123!',
    role: 'admin',
  });
  assert.equal(aliceReg.status, 201);
  assert.equal(aliceReg.body.user.role, 'user', 'Client-supplied role must be ignored');
  const aliceToken: string = aliceReg.body.token;

  const bobReg = await registerUser(baseUrl, {
    name: 'Bob Viewer',
    email: 'bob@example.com',
    password: 'Password123!',
  });
  assert.equal(bobReg.status, 201);
  const bobToken: string = bobReg.body.token;

  const charlieReg = await registerUser(baseUrl, {
    name: 'Charlie Stranger',
    email: 'charlie@example.com',
    password: 'Password123!',
  });
  assert.equal(charlieReg.status, 201);
  const charlieToken: string = charlieReg.body.token;

  await t.test('G1: Unauthenticated and unauthorized access is refused on the server', async () => {
    const unauthRes = await fetch(`${baseUrl}/api/documents`);
    assert.equal(unauthRes.status, 401);

    const upload = await uploadFile(
      baseUrl,
      aliceToken,
      'secret-plan.txt',
      'TOP SECRET LAUNCH DATA',
      'Launch Plan'
    );
    assert.equal(upload.status, 201);
    const docId: string = upload.body.document.id;

    // Charlie tries direct document endpoints by guessing/knowing docId
    for (const pathSuffix of ['', '/view', '/download', '/shares']) {
      const res = await fetch(`${baseUrl}/api/documents/${docId}${pathSuffix}`, {
        headers: { Authorization: `Bearer ${charlieToken}` },
      });
      assert.equal(res.status, 403, `Expected 403 for Charlie on /api/documents/${docId}${pathSuffix}`);
    }

    // Charlie's document list must not include Alice's private file
    const charlieListRes = await fetch(`${baseUrl}/api/documents`, {
      headers: { Authorization: `Bearer ${charlieToken}` },
    });
    const charlieList = await charlieListRes.json();
    assert.equal(charlieList.owned.length, 0);
    assert.equal(charlieList.sharedWithMe.length, 0);
  });

  await t.test('G3 & G4: Permission levels enforced and non-owners cannot share, revoke, or delete', async () => {
    const upload = await uploadFile(
      baseUrl,
      aliceToken,
      'compensation.txt',
      'CONFIDENTIAL PAYROLL',
      'Payroll 2026'
    );
    const docId: string = upload.body.document.id;

    // Alice grants Bob view-only access
    const shareRes = await fetch(`${baseUrl}/api/documents/${docId}/shares`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aliceToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ email: 'bob@example.com', permission: 'view' }),
    });
    assert.equal(shareRes.status, 201);
    const shareBody = await shareRes.json();
    const viewShareId: string = shareBody.share.id;
    const viewShareToken: string = shareBody.share.share_token;

    // Bob can view via docId and via share token
    const bobView = await fetch(`${baseUrl}/api/documents/${docId}/view`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert.equal(bobView.status, 200);
    assert.equal(await bobView.text(), 'CONFIDENTIAL PAYROLL');
    assert.match(bobView.headers.get('cache-control') || '', /no-store/);
    assert.match(bobView.headers.get('content-security-policy') || '', /sandbox/);

    const bobTokenView = await fetch(`${baseUrl}/api/share/${viewShareToken}/view`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert.equal(bobTokenView.status, 200);

    // Bob CANNOT download with view-only permission (both direct and via share token)
    const bobDownload = await fetch(`${baseUrl}/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert.equal(bobDownload.status, 403);

    const bobTokenDownload = await fetch(`${baseUrl}/api/share/${viewShareToken}/download`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert.equal(bobTokenDownload.status, 403);

    // Stranger Charlie CANNOT use Bob's share token
    const charlieTokenAttempt = await fetch(`${baseUrl}/api/share/${viewShareToken}/view`, {
      headers: { Authorization: `Bearer ${charlieToken}` },
    });
    assert.equal(charlieTokenAttempt.status, 403);

    // G4: Bob (recipient) and Charlie (stranger) CANNOT share, list shares, revoke, or delete Alice's doc
    for (const actorToken of [bobToken, charlieToken]) {
      const shareAttempt = await fetch(`${baseUrl}/api/documents/${docId}/shares`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${actorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ email: 'charlie@example.com', permission: 'download' }),
      });
      assert.equal(shareAttempt.status, 403);

      const revokeAttempt = await fetch(`${baseUrl}/api/documents/${docId}/shares/${viewShareId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${actorToken}` },
      });
      assert.equal(revokeAttempt.status, 403);

      const deleteAttempt = await fetch(`${baseUrl}/api/documents/${docId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${actorToken}` },
      });
      assert.equal(deleteAttempt.status, 403);
    }
  });

  await t.test('G2: Revocation takes effect immediately across document ID and share tokens', async () => {
    const upload = await uploadFile(
      baseUrl,
      aliceToken,
      'merger-brief.txt',
      'MERGER TERM SHEET',
      'Merger Brief'
    );
    const docId: string = upload.body.document.id;

    // Grant download access to Bob
    const shareRes = await fetch(`${baseUrl}/api/documents/${docId}/shares`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aliceToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ email: 'bob@example.com', permission: 'download' }),
    });
    assert.equal(shareRes.status, 201);
    const { share } = await shareRes.json();

    // Verify Bob can download right now
    const dlOk = await fetch(`${baseUrl}/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert.equal(dlOk.status, 200);
    assert.equal(await dlOk.text(), 'MERGER TERM SHEET');

    // Alice revokes Bob's share
    const revokeRes = await fetch(`${baseUrl}/api/documents/${docId}/shares/${share.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(revokeRes.status, 200);

    // Every path must refuse Bob immediately
    const postRevokeChecks = [
      `${baseUrl}/api/documents/${docId}`,
      `${baseUrl}/api/documents/${docId}/view`,
      `${baseUrl}/api/documents/${docId}/download`,
      `${baseUrl}/api/share/${share.share_token}`,
      `${baseUrl}/api/share/${share.share_token}/view`,
      `${baseUrl}/api/share/${share.share_token}/download`,
    ];
    for (const url of postRevokeChecks) {
      const res = await fetch(url, {
        headers: { Authorization: `Bearer ${bobToken}` },
      });
      assert.equal(res.status, 403, `Expected immediate 403 after revocation on ${url}`);
    }
  });

  await t.test('G5: Audit trail is scoped, complete, append-only, and tamper-evident', async () => {
    const upload = await uploadFile(
      baseUrl,
      aliceToken,
      'audit-check.txt',
      'AUDIT DATA',
      'Audit Target'
    );
    const docId: string = upload.body.document.id;

    // Charlie cannot inspect Alice's document audit log
    const charlieAuditRes = await fetch(`${baseUrl}/api/audit-logs?documentId=${docId}`, {
      headers: { Authorization: `Bearer ${charlieToken}` },
    });
    assert.equal(charlieAuditRes.status, 403);

    // HTTP mutations on audit logs are blocked (405)
    for (const method of ['PUT', 'PATCH', 'DELETE']) {
      const mutRes = await fetch(`${baseUrl}/api/audit-logs`, {
        method,
        headers: { Authorization: `Bearer ${aliceToken}` },
      });
      assert.equal(mutRes.status, 405);
    }

    // Alice deletes her document; audit history must remain intact
    const delRes = await fetch(`${baseUrl}/api/documents/${docId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(delRes.status, 200);

    const aliceAuditRes = await fetch(`${baseUrl}/api/audit-logs?documentId=${docId}`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(aliceAuditRes.status, 200);
    const aliceAudit = await aliceAuditRes.json();
    const actions = aliceAudit.logs.map((l: { action: string }) => l.action);
    assert.ok(actions.includes('UPLOAD'));
    assert.ok(actions.includes('DELETE'));

    // Database-level SQLite trigger blocks direct UPDATE on audit_logs
    const latestEntryId: string = aliceAudit.logs[0].id;
    await assert.rejects(
      async () => {
        await db.rawAttemptMutateAuditLogForTest?.(latestEntryId);
      },
      /append-only/i
    );

    // Hash-chain verification passes cleanly
    const verifyRes = await fetch(`${baseUrl}/api/audit-logs/verify`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(verifyRes.status, 200);
    const { verification } = await verifyRes.json();
    assert.equal(verification.valid, true);
    assert.ok(verification.totalEntries >= 10);
  });
});
