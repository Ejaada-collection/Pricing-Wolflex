# V.10: مرجع عقد API الموروث؛ التنفيذ PHP، وليس Python. راجع الاختبارات الجديدة.

# WOLFLEX V.9 API (same-origin JSON)
Auth: HttpOnly SameSite=Strict cookie, HTTPS Secure in production. POST requires Origin=WLX_ORIGIN and X-CSRF-Token (except login). JSON errors `{error}`; statuses 401/403/404/409/429. No public registration. API is internal, not a law-firm integration.

| Method/path | Role / details |
|---|---|
| POST /api/login | username, password, otp (required for enrolled admin/approver); returns user, csrf |
| GET /api/me | session user, csrf; includes must_change, mfa_required |
| POST /api/password | old, new; revokes sessions |
| POST /api/logout | revokes session |
| POST /api/mfa/setup | privileged user after password change; password; returns enrollment secret once |
| POST /api/mfa/confirm | otp; invalid code clears pending setup; revokes other sessions |
| GET /api/admin/users, /health, /audit | admin only |
| POST /api/admin/create | admin: username, name, role, password |
| POST /api/admin/reset, /toggle, /revoke | admin: id, password for reset |
| POST /api/admin/mfa-reset | admin: id, current admin password; forces target password change and new MFA |
| GET/POST /api/tickets | users: list own/create subject,description; admin lists all |
| POST /api/tickets/update | admin: id,status,reply |
| GET /api/settings | business roles: discount_limit, valid_days |
| GET /api/assessments | employee own; approver all; includes client_id and quote metadata |
| GET /api/assessments/{id} | snapshot, revision, state, owner, client_id |
| POST /api/assessments/{id} | snapshot,revision; optimistic concurrency, pricing caps, ledger validation |
| POST /api/assessments/{id}/approve or /rework | approver not owner: revision,note; notify owner |
| POST /api/assessments/{id}/issue | revision; PDF generated from approved snapshot on server; idempotent; totals, reference, expires |
| GET /api/assessments/{id}/pdf | authorized business role; archived PDF only; content hash verification |
| POST /api/assessments/{id}/status | status,contract_ref; valid state transition; contracted requires approver |
| GET /api/notifications | own recent decisions |
| POST /api/notifications/read | mark own notifications read |
| GET /api/dashboard | approver only; total quote count, clients, net quoted fees, contracts, conversion, statuses, staff metrics |

Assessment ID: `wfx-` + UUID. Client identity: HMAC of normalized name and phone; unrelated accounts cannot read other employees' records. Revision changes on saves and decisions; an approved snapshot cannot be altered without invalidation. Quotes are immutable, except separate lifecycle and entitlement ledger. Monetary totals from server Decimal; PDF inputs escaped and assets bundled. Quote validity uses Asia/Riyadh local date. Status expired computed for issued/sent after deadline. Accepted → contracted requires a real contract reference. All commercial records and PDFs encrypted, as detailed in README.


### V.9.1
التحقق من اكتمال جميع الأقسام المفعّلة وتحديد نعم/لا لكل قسم مفروض داخل `totals()` عند الاعتماد والإصدار؛ يعاد HTTP 400 مع أسماء المتطلبات غير المكتملة. المسودة لا تتطلب اكتمال الحقول لكن تبقى خاضعة لضوابط التسعير والصلاحيات وصحة البنية. الإصدار يتطلب اعتماداً صالحاً وآخر مراجعة. لا تغيير في مخطط البيانات أو نقاط API.
