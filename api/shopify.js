const CRM = 'https://fracore.vercel.app';
const MAX_BODY = 2 * 1024 * 1024;

const HEADERS = [
  'content-type',
  'x-shopify-hmac-sha256',
  'x-shopify-topic',
  'x-shopify-shop-domain',
  'x-shopify-webhook-id',
  'x-shopify-event-id',
  'x-shopify-api-version'
];

function reply(status, message) {
  return Response.json(
    { ok: status >= 200 && status < 300, message },
    {
      status,
      headers: { 'Cache-Control': 'no-store' }
    }
  );
}

export default {
  async fetch(request) {
    if (request.method !== 'POST') {
      return reply(405, 'Method not allowed');
    }

    const url = new URL(request.url);
    const match = /^\/api\/hooks\/shopify\/([a-f0-9]{48})$/.exec(url.pathname);
    const token = match?.[1] ?? url.searchParams.get('token') ?? '';

    if (!/^[a-f0-9]{48}$/.test(token)) {
      return reply(404, 'Not found');
    }

    const signature = request.headers.get('x-shopify-hmac-sha256');
    const topic = request.headers.get('x-shopify-topic');
    const shop = request.headers.get('x-shopify-shop-domain');

    if (!signature || !topic || !shop) {
      return reply(401, 'Unauthorized');
    }

    const bypass = process.env.FRACORE_BYPASS_SECRET;

    if (!bypass) {
      return reply(503, 'Service unavailable');
    }

    if (Number(request.headers.get('content-length') || 0) > MAX_BODY) {
      return reply(413, 'Payload too large');
    }

    const headers = new Headers();

    for (const name of HEADERS) {
      const value = request.headers.get(name);
      if (value) headers.set(name, value);
    }

    headers.set('x-vercel-protection-bypass', bypass);

    try {
      const body = await request.arrayBuffer();

      if (body.byteLength > MAX_BODY) {
        return reply(413, 'Payload too large');
      }

      const upstream = await fetch(
        `${CRM}/api/hooks/shopify/${token}`,
        {
          method: 'POST',
          headers,
          body,
          redirect: 'error',
          signal: AbortSignal.timeout(10000)
        }
      );

      if (upstream.ok) {
        return reply(200, 'Accepted');
      }

      if ([400, 401, 403, 404, 413, 429].includes(upstream.status)) {
        return reply(upstream.status, 'Request rejected');
      }

      return reply(502, 'Upstream error');

    } catch {
      return reply(502, 'Upstream unavailable');
    }
  }
};
