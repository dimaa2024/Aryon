"""Small ARM/Graph client using the existing Azure CLI login; never logs tokens."""
import json
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

SUBSCRIPTION = '77530460-253e-44f1-8c44-56bf67743cf1'
TENANT = '77ba7f29-78e7-421e-83e1-9638392d0dc4'
SCOPE = '/subscriptions/' + SUBSCRIPTION
ARM = 'https://management.azure.com'


class AzureClient:
    def __init__(self):
        self.tokens = {}

    def request(self, method, url, body=None):
        if url.startswith('/'):
            url = ARM + url
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname
        if parsed.scheme != 'https' or parsed.port not in (None, 443) or host not in ('management.azure.com', 'graph.microsoft.com'):
            raise ValueError('Unexpected API host')
        resource = 'https://' + host
        if resource not in self.tokens:
            self.tokens[resource] = subprocess.check_output(
                ['az', 'account', 'get-access-token', '--tenant', TENANT,
                 '--resource', resource, '--query', 'accessToken', '--output', 'tsv'],
                text=True).strip()
        headers = {'Authorization': 'Bearer ' + self.tokens[resource],
                   'Content-Type': 'application/json'}
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        # GET/PUT are idempotent: retry transient network failures, never HTTP errors.
        for attempt in range(4):
            try:
                return self._send(req)
            except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
                if isinstance(error, urllib.error.HTTPError) or attempt == 3:
                    raise
                time.sleep(5 * (attempt + 1))

    @staticmethod
    def _send(req):
        try:
            with urllib.request.urlopen(req, timeout=90) as response:
                raw = response.read()
                result = json.loads(raw) if raw else None
                return {'status': response.status, 'body': result,
                        'requestId': response.headers.get('x-ms-request-id'),
                        'correlationId': response.headers.get('x-ms-correlation-request-id')}
        except urllib.error.HTTPError as error:
            raw = error.read()
            try:
                result = json.loads(raw)
            except ValueError:
                result = {'message': raw.decode(errors='replace')[:2000]}
            return {'status': error.code, 'body': result,
                    'requestId': error.headers.get('x-ms-request-id'),
                    'correlationId': error.headers.get('x-ms-correlation-request-id')}

    def list_all(self, url):
        values = []
        while url:
            response = self.request('GET', url)
            if response['status'] != 200:
                raise RuntimeError(json.dumps(response))
            values.extend(response['body'].get('value', []))
            url = response['body'].get('nextLink') or response['body'].get('@odata.nextLink')
        return values
