import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { Router } from 'express';
import { createApp } from '../server.ts';
import {
  ApiResponseError,
  isJsonContentType,
  parseSafeApiJsonResponse,
  PREVIEW_SESSION_REFRESH_MESSAGE,
} from '../src/portal/context/AuthContext.tsx';

function assertNoRawHtmlOrJsonSyntaxLeak(message: string) {
  assert.equal(message.includes('<!doctype'), false);
  assert.equal(message.includes('<html'), false);
  assert.equal(message.includes('Unexpected token'), false);
  assert.equal(message.includes('is not valid JSON'), false);
}

describe('Safe API Response Parsing & Unknown /api/* JSON 404 Handling', () => {
  it('1. Detects HTML response (both text/html and mislabeled content-type) without invoking JSON parsing', async () => {
    const htmlBody = '<!doctype html><html lang="en"><head><title>Cookie check</title></head></html>';

    // Case A: Standard 200 text/html response (e.g. /__cookie_check.html or SPA fallback)
    const htmlRes = new Response(htmlBody, {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8' },
    });

    await assert.rejects(
      () => parseSafeApiJsonResponse(htmlRes, 'تعذر توثيق الجلسة على الخادم.'),
      (err: unknown) => {
        assert.ok(err instanceof ApiResponseError);
        assert.equal(err.code, 'HTML_RESPONSE_RECEIVED');
        assert.equal(err.message, PREVIEW_SESSION_REFRESH_MESSAGE);
        assertNoRawHtmlOrJsonSyntaxLeak(err.message);
        return true;
      },
    );

    // Case B: HTML payload served with text/plain or missing Content-Type
    const mislabeledHtmlRes = new Response(htmlBody, {
      status: 200,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });

    await assert.rejects(
      () => parseSafeApiJsonResponse(mislabeledHtmlRes, 'تعذر توثيق الجلسة على الخادم.'),
      (err: unknown) => {
        assert.ok(err instanceof ApiResponseError);
        assert.equal(err.code, 'HTML_RESPONSE_RECEIVED');
        assert.equal(err.message, PREVIEW_SESSION_REFRESH_MESSAGE);
        assertNoRawHtmlOrJsonSyntaxLeak(err.message);
        return true;
      },
    );
  });

  it('2. Detects redirected API responses (both manual 302/opaqueredirect and followed redirects)', async () => {
    // Spin up a minimal HTTP server simulating Nginx 302 -> /__cookie_check.html
    const proxyServer = http.createServer((req, res) => {
      if (req.url?.startsWith('/api/auth/session')) {
        res.statusCode = 302;
        res.setHeader('Location', '/__cookie_check.html?return_url=%2Fapi%2Fauth%2Fsession');
        res.end();
        return;
      }
      if (req.url?.startsWith('/__cookie_check.html')) {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.end('<!doctype html><html><head><title>Cookie check</title></head></html>');
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => {
      proxyServer.listen(0, '127.0.0.1', () => resolve());
    });

    const addr = proxyServer.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // Case A: redirect: 'manual' receives 302 directly (or opaqueredirect in browsers)
      const manualRes = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        redirect: 'manual',
      });
      await assert.rejects(
        () => parseSafeApiJsonResponse(manualRes, 'تعذر توثيق الجلسة على الخادم.'),
        (err: unknown) => {
          assert.ok(err instanceof ApiResponseError);
          assert.equal(err.code, 'PREVIEW_SESSION_REDIRECT');
          assert.equal(err.message, PREVIEW_SESSION_REFRESH_MESSAGE);
          assertNoRawHtmlOrJsonSyntaxLeak(err.message);
          return true;
        },
      );

      // Case B: redirect: 'follow' ends at 200 HTML with response.redirected === true
      const followedRes = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        redirect: 'follow',
      });
      assert.equal(followedRes.status, 200);
      assert.equal(followedRes.redirected, true);
      await assert.rejects(
        () => parseSafeApiJsonResponse(followedRes, 'تعذر توثيق الجلسة على الخادم.'),
        (err: unknown) => {
          assert.ok(err instanceof ApiResponseError);
          assert.equal(err.code, 'PREVIEW_SESSION_REDIRECT');
          assert.equal(err.message, PREVIEW_SESSION_REFRESH_MESSAGE);
          assertNoRawHtmlOrJsonSyntaxLeak(err.message);
          return true;
        },
      );

      // Case C: Browser opaqueredirect Response simulation
      const opaqueRedirect = Response.redirect(`${baseUrl}/__cookie_check.html`, 302);
      const fakeOpaque = {
        type: 'opaqueredirect',
        redirected: false,
        status: 0,
        ok: false,
        headers: opaqueRedirect.headers,
      } as unknown as Response;

      await assert.rejects(
        () => parseSafeApiJsonResponse(fakeOpaque, 'تعذر توثيق الجلسة على الخادم.'),
        (err: unknown) => {
          assert.ok(err instanceof ApiResponseError);
          assert.equal(err.code, 'PREVIEW_SESSION_REDIRECT');
          assert.equal(err.message, PREVIEW_SESSION_REFRESH_MESSAGE);
          return true;
        },
      );
    } finally {
      await new Promise<void>((resolve, reject) => {
        proxyServer.close((err) => (err ? reject(err) : resolve()));
      });
    }
  });

  it('3. Handles non-JSON responses and malformed application/json safely without leaking raw body or parse errors', async () => {
    assert.equal(isJsonContentType('application/json'), true);
    assert.equal(isJsonContentType('application/json; charset=utf-8'), true);
    assert.equal(isJsonContentType('application/problem+json; charset=utf-8'), true);
    assert.equal(isJsonContentType('text/html; charset=utf-8'), false);
    assert.equal(isJsonContentType('text/plain'), false);
    assert.equal(isJsonContentType(null), false);

    // Case A: Non-JSON text/plain 502 gateway message
    const plainRes = new Response('Bad Gateway internal upstream 10.0.0.1', {
      status: 502,
      headers: { 'Content-Type': 'text/plain' },
    });
    await assert.rejects(
      () => parseSafeApiJsonResponse(plainRes, 'تعذر توثيق الجلسة على الخادم.'),
      (err: unknown) => {
        assert.ok(err instanceof ApiResponseError);
        assert.equal(err.code, 'NON_JSON_RESPONSE');
        assert.equal(err.message, 'تعذر توثيق الجلسة على الخادم.');
        assert.equal(err.message.includes('Bad Gateway'), false);
        assertNoRawHtmlOrJsonSyntaxLeak(err.message);
        return true;
      },
    );

    // Case B: Malformed body with application/json Content-Type
    const brokenJsonRes = new Response('<!doctype html>broken', {
      status: 200,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    });
    await assert.rejects(
      () => parseSafeApiJsonResponse(brokenJsonRes, 'تعذر توثيق الجلسة على الخادم.'),
      (err: unknown) => {
        assert.ok(err instanceof ApiResponseError);
        assert.equal(err.code, 'INVALID_JSON_RESPONSE');
        assertNoRawHtmlOrJsonSyntaxLeak(err.message);
        return true;
      },
    );

    // Case C: Valid JSON 401 error propagates server Arabic error & code
    const jsonErrRes = new Response(
      JSON.stringify({ error: 'رمز الدخول غير صالح.', code: 'INVALID_TOKEN' }),
      {
        status: 401,
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
      },
    );
    await assert.rejects(
      () => parseSafeApiJsonResponse(jsonErrRes, 'تعذر توثيق الجلسة على الخادم.'),
      (err: unknown) => {
        assert.ok(err instanceof ApiResponseError);
        assert.equal(err.status, 401);
        assert.equal(err.code, 'INVALID_TOKEN');
        assert.equal(err.message, 'رمز الدخول غير صالح.');
        return true;
      },
    );

    // Case D: Valid JSON 200 succeeds
    const okRes = new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    });
    const parsed = await parseSafeApiJsonResponse<{ ok: boolean }>(okRes, 'fallback');
    assert.deepEqual(parsed, { ok: true });
  });

  it('4. Unknown /api/* routes return HTTP 404 JSON (never index.html) in both production and development modes', async () => {
    const emptyRouter = Router();

    // Production mode check
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-api-404-'));
    fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, 'dist', 'index.html'),
      '<!doctype html><html><body>SPA</body></html>',
      'utf8',
    );

    const prodApp = await createApp({
      isProduction: true,
      rootDir: tmpDir,
      portalRouter: emptyRouter,
      opsRouter: emptyRouter,
    });

    const prodServer = await new Promise<ReturnType<typeof prodApp.listen>>((resolve) => {
      const s = prodApp.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const addr = prodServer.address();
      assert.ok(addr && typeof addr === 'object');
      const prodBase = `http://127.0.0.1:${addr.port}`;

      for (const method of ['GET', 'POST'] as const) {
        const res = await fetch(`${prodBase}/api/unknown/route`, { method });
        assert.equal(res.status, 404);
        assert.match(res.headers.get('content-type') ?? '', /application\/json/i);
        const body = (await res.json()) as { code: string; error: string };
        assert.equal(body.code, 'API_NOT_FOUND');
      }

      const opsUnknown = await fetch(`${prodBase}/api/ops/unknown`);
      assert.equal(opsUnknown.status, 404);
      assert.match(opsUnknown.headers.get('content-type') ?? '', /application\/json/i);

      const health = await fetch(`${prodBase}/api/health`);
      assert.equal(health.status, 200);
      assert.deepEqual(await health.json(), { status: 'ok', service: 'raas' });

      const spaRoute = await fetch(`${prodBase}/dashboard`);
      assert.equal(spaRoute.status, 200);
      assert.match(spaRoute.headers.get('content-type') ?? '', /text\/html/i);
    } finally {
      await new Promise<void>((resolve, reject) => {
        prodServer.close((err) => (err ? reject(err) : resolve()));
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // Development mode (Vite middleware) check
    const prevDisableHmr = process.env.DISABLE_HMR;
    process.env.DISABLE_HMR = 'true';
    const devApp = await createApp({
      isProduction: false,
      portalRouter: emptyRouter,
      opsRouter: emptyRouter,
    });

    const devServer = await new Promise<ReturnType<typeof devApp.listen>>((resolve) => {
      const s = devApp.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const addr = devServer.address();
      assert.ok(addr && typeof addr === 'object');
      const devBase = `http://127.0.0.1:${addr.port}`;

      const devUnknownGet = await fetch(`${devBase}/api/nonexistent`);
      assert.equal(devUnknownGet.status, 404);
      assert.match(devUnknownGet.headers.get('content-type') ?? '', /application\/json/i);
      const devBody = (await devUnknownGet.json()) as { code: string };
      assert.equal(devBody.code, 'API_NOT_FOUND');

      const devUnknownPost = await fetch(`${devBase}/api/nonexistent`, { method: 'POST' });
      assert.equal(devUnknownPost.status, 404);
      assert.match(devUnknownPost.headers.get('content-type') ?? '', /application\/json/i);
    } finally {
      const viteServer = devApp.locals.viteServer as { close?: () => Promise<void> } | undefined;
      if (viteServer?.close) {
        await viteServer.close();
      }
      await new Promise<void>((resolve, reject) => {
        devServer.close((err) => (err ? reject(err) : resolve()));
      });
      if (prevDisableHmr === undefined) {
        delete process.env.DISABLE_HMR;
      } else {
        process.env.DISABLE_HMR = prevDisableHmr;
      }
    }
  });
});
