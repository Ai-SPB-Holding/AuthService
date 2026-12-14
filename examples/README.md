# Auth Service examples

| Path | Description |
|------|-------------|
| [python/README_iframe_demo.md](python/README_iframe_demo.md) | Iframe login demos (9898 public, 9999 confidential) |
| [python/README_iframe_demo_701x.md](python/README_iframe_demo_701x.md) | Policy demos on ports **7010–7012** (admin-seeded clients) |
| [python/README_dev_portal_7013.md](python/README_dev_portal_7013.md) | **Dev portal** flow + demo on port **7013** |
| [python/README_DOCKER.md](python/README_DOCKER.md) | `make -f Makefile.docker up-examples` (full Docker stack) |
| [python/auth_via_example.py](python/auth_via_example.py) | CLI password / refresh / introspect |
| [rust/iframe_demo/](rust/iframe_demo/) | Rust iframe demo (9898 / 9999) |

## Quick ports (Docker `up-examples`)

| Port | Service |
|------|---------|
| 8080 | Auth API |
| 5174 | Admin dashboard |
| 5175 | Dev portal UI |
| 7010–7012 | Iframe policy demos |
| 7013 | Dev portal OAuth client demo |
| 9898 / 9999 | Legacy iframe demos |
