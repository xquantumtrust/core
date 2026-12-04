# Read-only service discovery

In the `qt-agent discover` configuration, each adapter selects a service, one explicit configuration snapshot and a filesystem root with publicly named references. Multiple services can share a certificate. The report includes their individual use records. Files outside the configured root, unreadable files and unsupported bindings produce per-source diagnostics.

```json
{"adapters":[
 {"kind":"nginx","reference":"edge","service":"gateway","config":"/config/nginx.conf","root":"/mnt/gateway","virtualHost":"edge.example.test"},
 {"kind":"apache","reference":"web","service":"public-web","config":"/config/vhost.conf","root":"/mnt/web","virtualHost":"www.example.test"},
 {"kind":"docker","reference":"sidecar","service":"billing","config":"/config/billing-mounts.json","root":"/data/billing","certificatePath":"/etc/tls/cert.pem"}
]}
```

Select the file containing the relevant virtual host or its literal certificate directives. Variable expansion and includes require an explicitly resolved configuration snapshot. Export only the named container’s mount list using `docker inspect --format '{{json .Mounts}}' CONTAINER`. The Docker adapter reads this snapshot and resolves the most specific read-only bind. It requires no Docker socket. The agent does not reload services or rewrite configurations during discovery.

The parsers follow the certificate directives and bind metadata in the [Nginx SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html), [Apache mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html) and [Docker bind mounts](https://docs.docker.com/engine/storage/bind-mounts/).
