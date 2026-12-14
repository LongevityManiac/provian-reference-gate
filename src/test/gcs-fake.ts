/**
 * A Cloud Storage JSON API stand-in for tests, behind an injected `fetch`: media upload with
 * `ifGenerationMatch`, media download with `x-goog-generation`, object metadata, and the GCE
 * metadata server's token. Every request must carry the token the metadata server handed out.
 */
export class FakeGcs {
  readonly objects = new Map<string, { body: string; generation: number }>();
  /** Requests seen, `METHOD path?query` (tests count them). */
  readonly requests: string[] = [];
  tokenFetches = 0;
  /** Answer every storage write (or read) with this status instead. */
  failWrites: number | null = null;
  failReads: number | null = null;
  /** Leave `x-goog-generation` off media downloads (the store then reads the object's metadata). */
  omitGenerationHeader = false;
  private generation = 1000;

  constructor(readonly bucket = 'gate-state-test', readonly token = 'test-token') {}

  fetch(): typeof fetch {
    return (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      const method = init?.method ?? 'GET';
      this.requests.push(`${method} ${url.pathname}${url.search}`);
      if (url.hostname === 'metadata.google.internal') {
        if (new Headers(init?.headers).get('metadata-flavor') !== 'Google') return new Response('forbidden', { status: 403 });
        this.tokenFetches++;
        return Response.json({ access_token: this.token, expires_in: 3599, token_type: 'Bearer' });
      }
      if (url.origin !== 'https://storage.googleapis.com') return new Response('no such host', { status: 502 });
      if (new Headers(init?.headers).get('authorization') !== `Bearer ${this.token}`) return Response.json({ error: 'unauthorized' }, { status: 401 });
      const upload = new RegExp(`^/upload/storage/v1/b/${this.bucket}/o$`).exec(url.pathname);
      if (upload && method === 'POST') {
        if (this.failWrites !== null) return new Response('unavailable', { status: this.failWrites });
        const name = url.searchParams.get('name') ?? '';
        const want = url.searchParams.get('ifGenerationMatch');
        const current = this.objects.get(name);
        if (want === null) return new Response('the stores always send a precondition', { status: 400 });
        if (want === '0' ? current !== undefined : current === undefined || String(current.generation) !== want) {
          return Response.json({ error: { code: 412, message: 'conditionNotMet' } }, { status: 412 });
        }
        const generation = ++this.generation;
        this.objects.set(name, { body: typeof init?.body === 'string' ? init.body : '', generation });
        return Response.json({ name, bucket: this.bucket, generation: String(generation) });
      }
      const object = new RegExp(`^/storage/v1/b/${this.bucket}/o/(.+)$`).exec(url.pathname);
      if (object && method === 'GET') {
        if (this.failReads !== null) return new Response('unavailable', { status: this.failReads });
        const name = decodeURIComponent(object[1] as string);
        const current = this.objects.get(name);
        if (!current) return Response.json({ error: { code: 404 } }, { status: 404 });
        if (url.searchParams.get('alt') === 'media') {
          return new Response(current.body, { status: 200, headers: this.omitGenerationHeader ? {} : { 'x-goog-generation': String(current.generation) } });
        }
        return Response.json({ name, bucket: this.bucket, generation: String(current.generation) });
      }
      return new Response('unexpected request', { status: 400 });
    }) as typeof fetch;
  }
}
