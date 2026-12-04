// Serve the API under /api/* on each application's own host (RULE-C1, C5).
//
// The browser session cookie is `__Host-`, `SameSite=Strict`, and every
// cookie write must arrive with `Sec-Fetch-Site: same-origin`. That holds only
// when the API answers on the page's own origin, so each tenant gets a cache
// behaviour for /api/* whose origin is the API Gateway custom domain bound to
// that tenant's identity provider. This function runs on that behaviour, as a
// viewer-request function, and does two things:
//
//   * It removes the /api prefix, so /api/portal/auth/session reaches the
//     route /portal/auth/session. Anything that is not under /api/ is a 404
//     here: the behaviour's path pattern should already exclude it.
//   * It writes the viewer's address into `x-uid-viewer-ip`, overwriting any
//     value the client sent. The sign-in limits (A8) key on it, joined to
//     the edge address API Gateway sees. A caller that skips CloudFront can
//     still send the header, but only picks a key of its own.
//
// **Attach this only to an /api/* behaviour.** On any other behaviour it
// answers 404 to every request.
//
// Runtime is cloudfront-js-2.0: ES5-ish, no async, no network.

function handler(event) {
  var request = event.request;
  var uri = request.uri;

  if (uri.indexOf('/api/') !== 0 || uri.length === 5) {
    return { statusCode: 404, statusDescription: 'Not Found' };
  }

  request.uri = uri.substring(4);
  request.headers['x-uid-viewer-ip'] = { value: event.viewer.ip };
  return request;
}
