import test from "node:test";
import assert from "node:assert/strict";
import { AUTH_STORAGE_KEY, authenticatedFetch, getValidAccessToken, loginExtensionAccount, logoutExtensionAccount } from "../auth.mjs";

function setup(initial = null, apiUrl = "https://api.example") {
    let session = initial;
    const chrome = {
        storage: {
            sync: { get: async () => ({ spotFakeApiUrl: apiUrl }) },
            local: {
                get: async key => ({ [key]: session }),
                set: async value => { session = value[AUTH_STORAGE_KEY]; },
                remove: async () => { session = null; }
            }
        }
    };
    globalThis.chrome = chrome;
    return { getSession: () => session };
}

const loginPayload = {
    user: { id: "user-1", email: "person@example.test", created_at: "2026-01-01T00:00:00Z" },
    access_token: "access-token-value", refresh_token: "refresh-token-value-which-is-long-enough-to-be-secret",
    access_expires_in: 600, token_type: "Bearer"
};

test("extension login stores session tokens locally but never stores the password", async () => {
    const state = setup();
    let request;
    globalThis.fetch = async (url, options) => {
        request = { url, options };
        return { ok: true, status: 200, json: async () => loginPayload };
    };
    const result = await loginExtensionAccount("person@example.test", "correct horse battery staple");
    assert.equal(request.url, "https://api.example/api/v1/auth/extension/login");
    assert.deepEqual(JSON.parse(request.options.body), { email: "person@example.test", password: "correct horse battery staple" });
    assert.equal(result.user.email, "person@example.test");
    assert.equal("password" in state.getSession(), false);
    assert.equal("password_hash" in state.getSession(), false);
});

test("expired extension access token rotates refresh token before authenticated requests", async () => {
    const state = setup({
        access_token: "expired-access", refresh_token: loginPayload.refresh_token,
        access_expires_at: 1, user: loginPayload.user
    });
    let refreshCalls = 0;
    globalThis.fetch = async (url, options) => {
        assert.equal(url, "https://api.example/api/v1/auth/refresh");
        assert.deepEqual(JSON.parse(options.body), { refresh_token: loginPayload.refresh_token });
        refreshCalls += 1;
        return { ok: true, status: 200, json: async () => ({ ...loginPayload, access_token: "rotated-access", refresh_token: "rotated-refresh-token-with-sufficient-entropy" }) };
    };
    assert.equal(await getValidAccessToken(), "rotated-access");
    assert.equal(refreshCalls, 1);
    assert.equal(state.getSession().refresh_token, "rotated-refresh-token-with-sufficient-entropy");
});

test("expired session clears locally after server rejects refresh; local protection does not throw", async () => {
    const state = setup({
        access_token: "expired-access", refresh_token: loginPayload.refresh_token,
        access_expires_at: 1, user: loginPayload.user
    });
    globalThis.fetch = async () => ({ ok: false, status: 401, json: async () => ({ detail: "Session expired." }) });
    assert.equal(await getValidAccessToken(), null);
    assert.equal(state.getSession(), null);
});

test("logout always removes local credentials and reports an unconfirmed server revocation offline", async () => {
    const state = setup({ access_token: "access", refresh_token: loginPayload.refresh_token, user: loginPayload.user });
    globalThis.fetch = async () => { throw new TypeError("offline"); };
    const result = await logoutExtensionAccount();
    assert.deepEqual(result, { serverRevoked: false });
    assert.equal(state.getSession(), null);
});

test("authenticated extension fetch attaches bearer token when a session is active", async () => {
    setup({ access_token: "valid-access", refresh_token: "refresh", access_expires_at: Date.now() + 60000, user: loginPayload.user });
    let authorization;
    globalThis.fetch = async (_url, options) => {
        authorization = new Headers(options.headers).get("Authorization");
        return { ok: true, status: 200 };
    };
    await authenticatedFetch("https://api.example/api/v1/precheck", { method: "POST" });
    assert.equal(authorization, "Bearer valid-access");
});
