const CRM = 'https://fracore.vercel.app/api/hooks/whatsapp';
const MAX_BODY = 2 * 1024 * 1024;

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
    if (!['GET', 'POST'].includes(request.method)) {
      return reply(405, 'Method not allowed');
    }

    const bypass = process.env.FRACORE_BYPASS_SECRET;

    if (!bypass) {
      return reply(503, 'Service unavailable');
    }

    const headers = new Headers({
      'x-vercel-protection-bypass': bypass
    });

    try {
      if (request.method === 'GET') {
        const params = new URL(request.url).searchParams;

        const mode = params.get('hub.mode');
        const token = params.get('hub.verify_token');
        const challenge = params.get('hub.challenge');

        if (mode !== 'subscribe' ||
            !token ||
            token.length > 256 ||
            !challenge ||
            !/^\d{1,128}$/.test(challenge)) {
          return reply(400, 'Invalid verification request');
        }

        const target = new URL(CRM);

        target.searchParams.set('hub.mode', mode);
        target.searchParams.set('hub.verify_token', token);
        target.searchParams.set('hub.challenge', challenge);

        const upstream = await fetch(target, {
          method: 'GET',
          headers,
          redirect: 'error',
          cache: 'no-store',
          signal: AbortSignal.timeout(10000)
        });

        if (!upstream.ok) {
          return reply(
            [400, 401, 403].includes(upstream.status)
              ? upstream.status : 502,
            'Verification rejected'
          );
        }

        const result = await upstream.text();

        if (result !== challenge) {
          return reply(502, 'Invalid challenge response');
        }

        return new Response(challenge, {
          status: 200,
          headers: {
            'Content-Type': 'text/plain',
            'Cache-Control': 'no-store'
          }
        });
      }

      const signature = request.headers.get('x-hub-signature-256');

      if (!signature || !/^sha256=[a-f0-9]{64}$/.test(signature)) {
        return reply(401, 'Unauthorized');
      }

      if (Number(request.headers.get('content-length') || 0) > MAX_BODY) {
        return reply(413, 'Payload too large');
      }

      const body = await request.arrayBuffer();

      if (body.byteLength > MAX_BODY) {
        return reply(413, 'Payload too large');
      }

      headers.set('content-type', 'application/json');
      headers.set('x-hub-signature-256', signature);

      const upstream = await fetch(CRM, {
        method: 'POST',
        headers,
        body,
        redirect: 'error',
        signal: AbortSignal.timeout(15000)
      });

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
