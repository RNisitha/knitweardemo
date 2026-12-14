# Keepers Knitwear Security Specification

## 1. Access Control Model & Roles
- **Guest / Customer (Unauthenticated or Authenticated Shopper)**:
  - May read public catalog overrides (`/products/{productId}`) and promo codes (`/promos/{promoId}`).
  - May read `/test/connection` for connectivity probing.
  - May create a new order in `/orders/{orderId}` strictly with `status == 'pending'`, valid structure, `createdAt == request.time`, and matching `customerUid` (`'guest'` when unauthenticated, or `request.auth.uid` when signed in).
  - May create a newsletter/restock subscription in `/subscribers/{subscriberId}` with valid email and `createdAt == request.time`.
  - **Cannot** read, list, update, or delete other users' orders or any subscriber PII.
- **Authenticated Customer**:
  - May read (`/orders/{orderId}` via `get` or `list` constrained by `customerUid == request.auth.uid`) their own previously placed orders.
- **Store Admin (`isAdmin()`)**:
  - Identified via `/admins/{uid}` document lookup OR verified primary owner email (`nisithaweb@gmail.com` with `email_verified == true`).
  - Full read/write management of `/products`, `/orders` (status transitions while not in terminal state), `/promos`, `/subscribers`, and `/admins`.

## 2. Structural & Schema Invariants
- Default-deny catch-all at database root (`allow read, write: if false;`).
- Document ID format enforced via `isValidId(id)` (`^[a-zA-Z0-9_-]{1,128}$`).
- Exact allowlists via `keys().hasAll(...)` and `keys().hasOnly(...)` on every write rule to block shadow fields or mass-assignment attacks.
- Bounded sizes on every string and array (`lines.size() <= 50`, `variants.size() <= 12`, bounded string lengths).
- Server-enforced timestamps (`request.time`) on creation and updates.
- Terminal state protection: orders marked `'delivered'` or `'cancelled'` are locked against further status changes.

## 3. Conflict & Risk Check
- *Guest Checkout vs. PII Privacy*: Because shoppers can check out without signing in, `/orders` allows validated `create` without auth, while `read`/`list` strictly requires `isAdmin()` or `existing().customerUid == request.auth.uid`. This ensures customer addresses, emails, and phones cannot be scraped by third parties.
- *Healthcheck Document*: `/test/connection` allows `get` (single doc read only, no PII, no `write`) so client connectivity diagnostics accurately distinguish offline errors from rule errors.

## 4. "Dirty Dozen" Adversarial Test Scenarios
1. Unauthenticated `list` on `/orders` -> **DENY** (protects customer PII).
2. Unauthenticated `get` on `/subscribers/{id}` -> **DENY** (protects subscriber emails).
3. Non-admin signed-in user trying to `create` `/products/kk-99` -> **DENY**.
4. Non-admin signed-in user trying to `update` `/orders/{id}` status to `'shipped'` -> **DENY**.
5. Authenticated user creating order with spoofed `customerUid` (another user's UID) -> **DENY**.
6. Attacker creating `/orders/{id}` with forged `status: 'delivered'` -> **DENY** (must be `'pending'`).
7. Attacker injecting extra shadow field `isAdmin: true` into `/orders/{id}` -> **DENY** (`hasOnly`).
8. Attacker passing backdated `createdAt` timestamp -> **DENY** (`== request.time`).
9. Attacker trying to escalate privileges by creating `/admins/{selfUid}` -> **DENY** (requires existing `isAdmin()`).
10. Admin trying to mutate an already `'delivered'` order back to `'pending'` -> **DENY** (terminal state lock).
11. Attacker creating `/products/{id}` with negative price (`-500`) -> **DENY** (`price >= 100`).
12. Attacker submitting oversized payload (`lines.size() > 50` or 10KB name string) -> **DENY**.
