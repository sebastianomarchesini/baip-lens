import { describe, expect, it, vi } from 'vitest';
import { HttpBodyTooLargeError, HttpNetworkError } from '../../src/http/errors.js';
import { HttpClient } from '../../src/http/httpClient.js';
import {
  EgressPolicy,
  cfApiRule,
  type HttpMethod,
  logCacheRule,
  uaaRule,
} from '../../src/net/allowlist.js';
import { EgressDeniedError } from '../../src/net/errors.js';
import { FakeFetch, jsonResponse, noSleep } from '../support/fakeFetch.js';

const api = new URL('https://api.cf.example.org');

function client(fake: FakeFetch, extra: Partial<ConstructorParameters<typeof HttpClient>[0]> = {}) {
  const policy = new EgressPolicy();
  policy.add(cfApiRule(api));
  return new HttpClient({
    policy,
    userAgent: 'baip-lens/test',
    fetch: fake.fetch,
    sleep: noSleep,
    random: () => 0.5,
    ...extra,
  });
}

describe('HttpClient', () => {
  describe('read-only guarantee for the CF API', () => {
    it.each(['POST', 'PUT', 'PATCH', 'DELETE'])(
      'refuses %s before anything is sent',
      async (method) => {
        const fake = new FakeFetch();
        const http = client(fake);
        await expect(
          http.request({
            url: new URL('/v3/apps/guid', api),
            method: method as HttpMethod,
            headers: { authorization: 'bearer t' },
          }),
        ).rejects.toBeInstanceOf(EgressDeniedError);
        expect(fake.calls).toHaveLength(0);
      },
    );

    it('get() sends GET without a body even when the request object carries others', async () => {
      const fake = new FakeFetch().on('GET', 'api.cf.example.org/v3/apps', jsonResponse({}));
      // Structural typing lets extra fields through; get() must override them.
      const smuggled = { url: new URL('/v3/apps', api), method: 'DELETE', body: 'x' };
      await client(fake).get(smuggled);
      expect(fake.calls.map((c) => [c.method, c.body])).toEqual([['GET', undefined]]);
    });

    it('refuses a credential its host may not receive, before anything is sent', async () => {
      const fake = new FakeFetch();
      const policy = new EgressPolicy();
      policy.add(cfApiRule(api));
      policy.add(uaaRule(new URL('https://uaa.cf.example.org')));
      policy.add(logCacheRule(new URL('https://log-cache.cf.example.org')));
      const http = new HttpClient({ policy, userAgent: 't', fetch: fake.fetch, sleep: noSleep });
      const secret = 'Basic Y2xpZW50OnNlY3JldA==';
      const app = 'a99a0000-0000-4000-8000-0000000000aa';
      const refused: [HttpMethod, string, Record<string, string>][] = [
        // The CF token goes to the CF API and the log cache only...
        ['POST', 'https://uaa.cf.example.org/oauth/token', { authorization: 'bearer cf-token' }],
        ['POST', 'https://api.osv.dev/v1/querybatch', { Authorization: 'Bearer cf-token' }],
        ['GET', 'https://endoflife.date/api/v1/products/nodejs', { authorization: 'bearer t' }],
        ['GET', 'https://ui5.sap.com/versionoverview.json', { authorization: 'bearer t' }],
        // ...the client secret to the token endpoint only...
        ['GET', 'https://api.cf.example.org/v3/apps', { authorization: secret }],
        ['GET', `https://log-cache.cf.example.org/api/v1/read/${app}`, { authorization: secret }],
        // ...and an Authorization header of any other kind nowhere.
        ['GET', 'https://api.cf.example.org/v3/apps', { authorization: 'Token abc' }],
        ['GET', `https://log-cache.cf.example.org/api/v1/read/${app}`, { authorization: 'x' }],
      ];
      for (const [method, url, headers] of refused) {
        await expect(
          http.request({ url: new URL(url), method, headers }),
          `${method} ${url}`,
        ).rejects.toThrow(/credentials may not be sent to this host/);
      }
      expect(fake.calls).toHaveLength(0);
    });

    it('refuses hosts that are not on the allow-list', async () => {
      const fake = new FakeFetch();
      await expect(
        client(fake).request({ url: new URL('https://attacker.example.com/v3/apps') }),
      ).rejects.toBeInstanceOf(EgressDeniedError);
      expect(fake.calls).toHaveLength(0);
    });
  });

  it('sends GET with a user agent and never follows redirects', async () => {
    const fake = new FakeFetch().on(
      'GET',
      'api.cf.example.org/v3/apps',
      new Response(null, { status: 302, headers: { location: 'https://elsewhere.example.com/' } }),
    );
    const res = await client(fake).request({ url: new URL('/v3/apps', api) });
    expect(res.status).toBe(302);
    expect(fake.calls).toHaveLength(1);
    expect(fake.calls[0]?.redirect).toBe('manual');
    expect(fake.calls[0]?.headers['user-agent']).toBe('baip-lens/test');
  });

  it('retries 503 with backoff and then succeeds', async () => {
    const sleep = vi.fn(noSleep);
    const fake = new FakeFetch()
      .on('GET', 'api.cf.example.org/v3/apps', jsonResponse({}, 503), 1)
      .on('GET', 'api.cf.example.org/v3/apps', jsonResponse({ ok: true }));
    const res = await client(fake, { sleep }).request({ url: new URL('/v3/apps', api) });
    expect(res.status).toBe(200);
    expect(fake.calls).toHaveLength(2);
    expect(sleep).toHaveBeenCalledWith(375); // 500ms * (0.5 + 0.5/2)
  });

  it('honours Retry-After on 429', async () => {
    const sleep = vi.fn(noSleep);
    const fake = new FakeFetch()
      .on('GET', 'api.cf.example.org/v3/apps', jsonResponse({}, 429, { 'retry-after': '7' }), 1)
      .on('GET', 'api.cf.example.org/v3/apps', jsonResponse({}));
    await client(fake, { sleep }).request({ url: new URL('/v3/apps', api) });
    expect(sleep).toHaveBeenCalledWith(7000);
  });

  it('caps a very long Retry-After', async () => {
    const sleep = vi.fn(noSleep);
    const fake = new FakeFetch()
      .on('GET', 'api.cf.example.org/v3/apps', jsonResponse({}, 429, { 'retry-after': '99999' }), 1)
      .on('GET', 'api.cf.example.org/v3/apps', jsonResponse({}));
    await client(fake, { sleep }).request({ url: new URL('/v3/apps', api) });
    expect(sleep).toHaveBeenCalledWith(120_000);
  });

  it('returns the last response when retries are exhausted', async () => {
    const fake = new FakeFetch().on('GET', 'api.cf.example.org/v3/apps', () =>
      jsonResponse({}, 503),
    );
    const res = await client(fake, { maxRetries: 2 }).request({ url: new URL('/v3/apps', api) });
    expect(res.status).toBe(503);
    expect(fake.calls).toHaveLength(3);
  });

  it('retries network errors, then reports them without the query string', async () => {
    const fake = new FakeFetch().on('GET', /api\.cf\.example\.org/, () => {
      throw new TypeError('fetch failed');
    });
    const request = client(fake, { maxRetries: 1 }).request({
      url: new URL('/v3/apps?names=secret-app', api),
    });
    await expect(request).rejects.toBeInstanceOf(HttpNetworkError);
    await expect(request).rejects.not.toThrow(/secret-app/);
    expect(fake.calls).toHaveLength(2);
  });

  it('does not retry when retry is false', async () => {
    const fake = new FakeFetch().on('GET', 'api.cf.example.org/v3/apps', () =>
      jsonResponse({}, 503),
    );
    await client(fake).request({ url: new URL('/v3/apps', api), retry: false });
    expect(fake.calls).toHaveLength(1);
  });

  describe('a connection that fails while the answer is read', () => {
    /** An answer whose headers and first bytes arrive, and then the connection is gone. */
    function brokenAnswer(error: Error = new TypeError('terminated')): Response {
      return new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('{"resources":['));
          },
          pull(controller) {
            controller.error(error);
          },
        }),
      );
    }

    it('reads again, like after a connection that failed before the answer', async () => {
      const fake = new FakeFetch()
        .on('GET', 'api.cf.example.org/v3/apps', () => brokenAnswer(), 2)
        .on('GET', 'api.cf.example.org/v3/apps', () => jsonResponse({ resources: [] }));
      const sleep = vi.fn(noSleep);
      const res = await client(fake, { maxRetries: 2, sleep }).request({
        url: new URL('/v3/apps', api),
      });
      expect(res.text).toBe('{"resources":[]}');
      expect(fake.calls).toHaveLength(3);
      // Backoff between the tries, as after a failed connection: 500 ms, then 1 s, at 75%.
      expect(sleep.mock.calls).toEqual([[375], [750]]);
    });

    it('reports a network error once the repeats are used up, without the query string', async () => {
      const fake = new FakeFetch().on('GET', /api\.cf\.example\.org/, () => brokenAnswer());
      const request = client(fake, { maxRetries: 2 }).request({
        url: new URL('/v3/apps?names=secret-app', api),
      });
      await expect(request).rejects.toBeInstanceOf(HttpNetworkError);
      await expect(request).rejects.toThrow(/terminated/);
      await expect(request).rejects.not.toThrow(/secret-app/);
      expect(fake.calls).toHaveLength(3);
    });

    it('treats a timeout that fires while the answer is read the same way', async () => {
      const timeout = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
      const fake = new FakeFetch().on('GET', /api\.cf\.example\.org/, () => brokenAnswer(timeout));
      const request = client(fake, { maxRetries: 1 }).request({ url: new URL('/v3/apps', api) });
      await expect(request).rejects.toBeInstanceOf(HttpNetworkError);
      expect(fake.calls).toHaveLength(2);
    });

    it('does not read again when retry is false', async () => {
      const fake = new FakeFetch().on('GET', /api\.cf\.example\.org/, () => brokenAnswer());
      const request = client(fake).request({ url: new URL('/v3/apps', api), retry: false });
      await expect(request).rejects.toBeInstanceOf(HttpNetworkError);
      expect(fake.calls).toHaveLength(1);
    });

    it('does not read an answer again that was too large', async () => {
      const fake = new FakeFetch().on(
        'GET',
        'api.cf.example.org/v3/apps',
        () => new Response('x'.repeat(2048)),
      );
      await expect(
        client(fake, { maxRetries: 2 }).request({ url: new URL('/v3/apps', api), maxBytes: 1024 }),
      ).rejects.toBeInstanceOf(HttpBodyTooLargeError);
      expect(fake.calls).toHaveLength(1);
    });
  });

  /*
   * A caller can hand the client a sleep that refuses to wait (the dependency
   * lookup does, once a source has made it wait too long). The refusal ends
   * the request as it is, and the request gives its place back.
   */
  describe('a wait that the sleep refuses', () => {
    const url = new URL('/v3/apps', api);
    const refusal = new Error('no more waiting');
    const now = 1_000_000_000_000;
    const lowBudget = {
      'x-ratelimit-limit': '1000',
      'x-ratelimit-remaining': '10',
      'x-ratelimit-reset': String(now / 1000 + 40),
    };
    /** An answer that breaks off after its first bytes. */
    const brokenBody = (): Response =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('{"resources":['));
          },
          pull(controller) {
            controller.error(new TypeError('terminated'));
          },
        }),
      );
    /** What the first request is answered with, and whether the wait comes before the request after it. */
    const cases: [string, () => Response, 'retry' | 'pacing'][] = [
      [
        'the pause after a connection that failed',
        () => {
          throw new TypeError('fetch failed');
        },
        'retry',
      ],
      ['the pause after a 503', () => jsonResponse({}, 503), 'retry'],
      [
        'the time a Retry-After asks for',
        () => jsonResponse({}, 429, { 'retry-after': '7' }),
        'retry',
      ],
      ['the pause after an answer that broke off', brokenBody, 'retry'],
      [
        'the pacing before a request when the budget is low',
        () => jsonResponse({}, 200, lowBudget),
        'pacing',
      ],
    ];

    it.each(cases)(
      'ends the request with the error of the sleep, and frees its place: %s',
      async (_name, first, wait) => {
        let refusing = true;
        const sleep = vi.fn((): Promise<void> =>
          refusing ? Promise.reject(refusal) : Promise.resolve(),
        );
        const fake = new FakeFetch()
          .on('GET', 'api.cf.example.org/v3/apps', first, 1)
          .on('GET', 'api.cf.example.org/v3/apps', () => jsonResponse({ ok: true }));
        // One request at a time: a place that was not given back would hold the next one for ever.
        const http = client(fake, { sleep, concurrency: 1, maxRetries: 2, now: () => now });
        // The pacing is asked for by the request after the one whose answer showed the budget.
        if (wait === 'pacing') await http.request({ url });
        // The error as it was thrown, not wrapped as a network error; and nothing is sent after it.
        await expect(http.request({ url })).rejects.toBe(refusal);
        expect(sleep).toHaveBeenCalledTimes(1);
        expect(fake.calls).toHaveLength(1);
        refusing = false;
        const next = await http.request({ url });
        expect(next.status).toBe(200);
        expect(fake.calls).toHaveLength(2);
      },
      5_000,
    );
  });

  it('cuts off bodies above the size limit', async () => {
    const fake = new FakeFetch().on(
      'GET',
      'api.cf.example.org/v3/apps',
      new Response('x'.repeat(2048)),
    );
    await expect(
      client(fake).request({ url: new URL('/v3/apps', api), maxBytes: 1024 }),
    ).rejects.toBeInstanceOf(HttpBodyTooLargeError);
  });

  it('rejects a declared content-length above the limit without reading', async () => {
    const fake = new FakeFetch().on(
      'GET',
      'api.cf.example.org/v3/apps',
      new Response('small', { headers: { 'content-length': '999999' } }),
    );
    await expect(
      client(fake).request({ url: new URL('/v3/apps', api), maxBytes: 1024 }),
    ).rejects.toBeInstanceOf(HttpBodyTooLargeError);
  });

  it('limits concurrency', async () => {
    let inFlight = 0;
    let peak = 0;
    const fake = new FakeFetch().on('GET', /api\.cf\.example\.org/, async () => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await new Promise((resolve) => setTimeout(resolve, 5));
      inFlight -= 1;
      return jsonResponse({});
    });
    const http = client(fake, { concurrency: 2 });
    await Promise.all(
      Array.from({ length: 6 }, (_, i) => http.request({ url: new URL(`/v3/apps/${i}`, api) })),
    );
    expect(peak).toBe(2);
    expect(fake.calls).toHaveLength(6);
  });

  it('paces requests once the rate-limit budget runs low', async () => {
    const now = 1_000_000_000_000;
    const sleep = vi.fn(noSleep);
    const fake = new FakeFetch().on('GET', /api\.cf\.example\.org/, () =>
      jsonResponse({}, 200, {
        'x-ratelimit-limit': '1000',
        'x-ratelimit-remaining': '10',
        'x-ratelimit-reset': String(now / 1000 + 40),
      }),
    );
    const http = client(fake, { sleep, now: () => now });
    await http.request({ url: new URL('/v3/a', api) });
    expect(sleep).not.toHaveBeenCalled();
    await http.request({ url: new URL('/v3/b', api) });
    expect(sleep).toHaveBeenCalledWith(4000); // 40s window / 10 remaining
  });
});
