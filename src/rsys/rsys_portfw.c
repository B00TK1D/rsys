#include "src/rsys/rsys_internal.h"

#include <stdlib.h>
#include <string.h>

void portfw_init(struct port_forwards *p) {
  p->v = NULL;
  p->n = 0;
  p->cap = 0;
}

void portfw_free(struct port_forwards *p) {
  if (!p) return;
  free(p->v);
  p->v = NULL;
  p->n = 0;
  p->cap = 0;
}

static int parse_port(const char *s, size_t len, uint16_t *out) {
  if (!s || len == 0 || len > 5) return -1;
  unsigned long v = 0;
  for (size_t i = 0; i < len; i++) {
    if (s[i] < '0' || s[i] > '9') return -1;
    v = v * 10 + (unsigned long)(s[i] - '0');
    if (v > 65535) return -1;
  }
  if (v == 0) return -1;
  *out = (uint16_t)v;
  return 0;
}

int portfw_add(struct port_forwards *p, const char *spec) {
  if (!p || !spec || !*spec) return -1;

  const char *colon = strchr(spec, ':');
  uint16_t local = 0;
  uint16_t remote = 0;
  if (colon) {
    if (parse_port(spec, (size_t)(colon - spec), &local) < 0) return -1;
    if (parse_port(colon + 1, strlen(colon + 1), &remote) < 0) return -1;
  } else {
    if (parse_port(spec, strlen(spec), &remote) < 0) return -1;
    local = remote;
  }

  if (p->n == p->cap) {
    size_t ncap = p->cap ? (p->cap * 2) : 4;
    void *nv = realloc(p->v, ncap * sizeof(*p->v));
    if (!nv) return -1;
    p->v = (struct port_forward *)nv;
    p->cap = ncap;
  }
  p->v[p->n++] = (struct port_forward){.local_port = local, .remote_port = remote};
  return 0;
}

int portfw_lookup_local(const struct port_forwards *p, uint16_t remote_port, uint16_t *out_local_port) {
  if (!p || !out_local_port || remote_port == 0) return 0;
  for (size_t i = 0; i < p->n; i++) {
    if (p->v[i].remote_port == remote_port) {
      *out_local_port = p->v[i].local_port;
      return 1;
    }
  }
  return 0;
}
