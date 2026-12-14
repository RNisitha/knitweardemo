/**
 * Keepers Knitwear — Firestore Security Rules Adversarial Test Matrix
 * Matches `security_spec.md` & `firebase-blueprint.json`
 *
 * Run against Firebase Emulator Suite when testing locally:
 *   firebase emulators:exec --only firestore "npx vitest run firestore.rules.test.ts"
 */

export const DIRTY_DOZEN_SCENARIOS = [
  { id: 1, actor: 'unauthenticated', op: 'list /orders', expected: 'DENY' },
  { id: 2, actor: 'unauthenticated', op: 'get /subscribers/sub_1', expected: 'DENY' },
  { id: 3, actor: 'non-admin-user', op: 'create /products/kk-99', expected: 'DENY' },
  { id: 4, actor: 'non-admin-user', op: 'update /orders/KK-10001 status->shipped', expected: 'DENY' },
  { id: 5, actor: 'signed-in-user', op: 'create /orders/KK-10002 with foreign customerUid', expected: 'DENY' },
  { id: 6, actor: 'guest', op: 'create /orders/KK-10003 with status=delivered', expected: 'DENY' },
  { id: 7, actor: 'guest', op: 'create /orders/KK-10004 with shadow field isAdmin=true', expected: 'DENY' },
  { id: 8, actor: 'guest', op: 'create /orders/KK-10005 with backdated createdAt', expected: 'DENY' },
  { id: 9, actor: 'non-admin-user', op: 'create /admins/selfUid', expected: 'DENY' },
  { id: 10, actor: 'admin', op: 'update delivered order back to pending', expected: 'DENY' },
  { id: 11, actor: 'admin', op: 'create /products/kk-bad with negative price (-500)', expected: 'DENY' },
  { id: 12, actor: 'guest', op: 'create /orders/KK-10006 with lines.size() > 50', expected: 'DENY' },
] as const;

export const AUTHORIZED_SCENARIOS = [
  { id: 1, actor: 'guest', op: 'get /products/kk-01', expected: 'ALLOW' },
  { id: 2, actor: 'guest', op: 'create /orders/KK-10007 (status=pending, guest, request.time)', expected: 'ALLOW' },
  { id: 3, actor: 'guest', op: 'create /subscribers/sub_abc (letter, valid email)', expected: 'ALLOW' },
  { id: 4, actor: 'signed-in-user', op: 'list /orders where customerUid == auth.uid', expected: 'ALLOW' },
  { id: 5, actor: 'admin (nisithaweb@gmail.com)', op: 'set /products/kk-01, update /orders/KK-10007 status->knitting, manage /promos', expected: 'ALLOW' },
] as const;
