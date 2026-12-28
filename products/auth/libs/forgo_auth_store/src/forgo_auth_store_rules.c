/*
    forgo_auth_store_rules.c
    ------------------------
    The rules of a domain as JSON.
*/

#include "forgo_auth_store_rules.h"
#include "forgo_auth_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int forgo_auth_store_name_ok(const char *name, size_t cap) {
  size_t len = strlen(name);
  if (len == 0 || len >= cap)
    return 0;
  for (const char *p = name; *p; p++)
    if (*p <= ' ' || *p > '~' || *p == '"' || *p == '\\')
      return 0;
  return 1;
}

const ForgoAuthStoreRole *
forgo_auth_store_find_role(const ForgoAuthStoreDomain *d, const char *name) {
  for (int i = 0; i < d->num_roles; i++)
    if (strcmp(d->roles[i].name, name) == 0)
      return &d->roles[i];
  return NULL;
}

/* A string of an object. One that isn't there is "". */
static int read_text(const char *obj, const char *key, char *out, size_t cap) {
  int rc = forgo_json_find_text(obj, key, out, cap);
  return rc == 0 || rc == -1 ? 0 : -1;
}

/* The scopes of a role */
static int read_words(const char *obj, char *out, size_t cap) {
  out[0] = '\0';
  const char *list = forgo_json_find(obj, "scopes");
  if (!list)
    return 0;
  const char *p = forgo_json_first(list);
  for (; p && *p == '"'; p = forgo_json_next(p)) {
    char word[FORGO_AUTH_STORE_MAX_SCOPE_NAME];
    if (forgo_json_text(p, word, sizeof(word)) != 0 ||
        !forgo_auth_store_name_ok(word, sizeof(word)) ||
        forgo_auth_util_add_word(out, cap, word) != 0)
      return -1;
  }
  return *list == '[' && !p ? 0 : -1;
}

/* These read one element. In a list its name is in the object. In an object it
   is the key: then name isn't NULL, and what follows it is the description of a
   scope, or the object of a role. */
static int read_scope(ForgoAuthStoreDomain *d, const char *name,
                      const char *value) {
  if (d->num_scopes >= FORGO_AUTH_STORE_MAX_DOMAIN_SCOPES)
    return -1;
  ForgoAuthStoreScope *s = &d->scopes[d->num_scopes];
  if (name) {
    if ((size_t)snprintf(s->name, sizeof(s->name), "%s", name) >=
            sizeof(s->name) ||
        forgo_json_text(value, s->description, sizeof(s->description)) != 0)
      return -1;
  } else if (read_text(value, "name", s->name, sizeof(s->name)) != 0 ||
             read_text(value, "description", s->description,
                       sizeof(s->description)) != 0) {
    return -1;
  }
  if (!forgo_auth_store_name_ok(s->name, sizeof(s->name)))
    return -1;
  for (int i = 0; i < d->num_scopes; i++)
    if (strcmp(d->scopes[i].name, s->name) == 0)
      return -1;
  d->num_scopes++;
  return 0;
}

static int read_role(ForgoAuthStoreDomain *d, const char *name,
                     const char *value) {
  if (d->num_roles >= FORGO_AUTH_STORE_MAX_DOMAIN_ROLES)
    return -1;
  ForgoAuthStoreRole *r = &d->roles[d->num_roles];
  if (name &&
      (size_t)snprintf(r->name, sizeof(r->name), "%s", name) >= sizeof(r->name))
    return -1;
  if (*value != '{' ||
      (!name && read_text(value, "name", r->name, sizeof(r->name)) != 0) ||
      !forgo_auth_store_name_ok(r->name, sizeof(r->name)) ||
      read_words(value, r->scopes, sizeof(r->scopes)) != 0 ||
      forgo_auth_store_find_role(d, r->name))
    return -1;
  d->num_roles++;
  return 0;
}

static int read_link(ForgoAuthStoreDomain *d, const char *name,
                     const char *obj) {
  if (name || d->num_links >= FORGO_AUTH_STORE_MAX_DOMAIN_LINKS)
    return -1;
  ForgoAuthStoreLink *l = &d->links[d->num_links];
  if (read_text(obj, "label", l->label, sizeof(l->label)) != 0 ||
      read_text(obj, "url", l->url, sizeof(l->url)) != 0)
    return -1;
  /* It is a link on users' pages: nothing that runs there */
  if (l->url[0] && strncmp(l->url, "https://", 8) != 0 &&
      strncmp(l->url, "http://", 7) != 0)
    return -1;
  if (l->label[0] || l->url[0])
    d->num_links++;
  return 0;
}

int forgo_auth_store_read_rules(ForgoAuthStoreDomain *d, const char *json,
                                char *why, size_t cap) {
  const struct {
    const char *key;
    int *num;
    int (*read)(ForgoAuthStoreDomain *, const char *, const char *);
  } LISTS[] = {{"scopes", &d->num_scopes, read_scope},
               {"roles", &d->num_roles, read_role},
               {"links", &d->num_links, read_link}};
  for (size_t i = 0; i < sizeof(LISTS) / sizeof(LISTS[0]); i++) {
    const char *list = forgo_json_find(json, LISTS[i].key);
    if (!list)
      continue;
    *LISTS[i].num = 0;
    int ok = 1;
    if (*list == '{') {
      char name[FORGO_AUTH_STORE_MAX_SCOPE_NAME + 1] = "";
      int more;
      while ((more = forgo_json_next_member(&list, name, sizeof(name))) == 1 &&
             LISTS[i].read(d, name, list) == 0)
        ;
      ok = more == 0;
    } else {
      const char *p = forgo_json_first(list);
      while (p && *p == '{' && LISTS[i].read(d, NULL, p) == 0)
        p = forgo_json_next(p);
      ok = *list == '[' && !p;
    }
    if (!ok) {
      snprintf(
          why, cap,
          "%s: number %d isn't valid, or there twice, or too long, or they "
          "are too many",
          LISTS[i].key, *LISTS[i].num + 1);
      return -1;
    }
  }
  if (forgo_json_find_flag(json, "members_only", &d->members_only) ==
      FORGO_JSON_WRONG_TYPE) {
    snprintf(why, cap, "members_only must be true or false");
    return -1;
  }
  return 0;
}

static void write_rules(ForgoJsonWriter *w, const ForgoAuthStoreDomain *d) {
  forgo_json_write_obj_open(w);
  forgo_json_write_key(w, "scopes");
  forgo_json_write_arr_open(w);
  for (int i = 0; i < d->num_scopes; i++) {
    forgo_json_write_obj_open(w);
    forgo_json_write_kv_str(w, "name", d->scopes[i].name);
    forgo_json_write_kv_str(w, "description", d->scopes[i].description);
    forgo_json_write_obj_close(w);
  }
  forgo_json_write_arr_close(w);
  forgo_json_write_key(w, "roles");
  forgo_json_write_arr_open(w);
  for (int i = 0; i < d->num_roles; i++) {
    forgo_json_write_obj_open(w);
    forgo_json_write_kv_str(w, "name", d->roles[i].name);
    forgo_json_write_words(w, "scopes", d->roles[i].scopes);
    forgo_json_write_obj_close(w);
  }
  forgo_json_write_arr_close(w);
  forgo_json_write_key(w, "links");
  forgo_json_write_arr_open(w);
  for (int i = 0; i < d->num_links; i++) {
    forgo_json_write_obj_open(w);
    forgo_json_write_kv_str(w, "label", d->links[i].label);
    forgo_json_write_kv_str(w, "url", d->links[i].url);
    forgo_json_write_obj_close(w);
  }
  forgo_json_write_arr_close(w);
  forgo_json_write_kv_bool(w, "members_only", d->members_only);
  forgo_json_write_obj_close(w);
}

char *forgo_auth_store_rules_json(const ForgoAuthStoreDomain *d) {
  /* A character takes up to six in JSON */
  size_t cap = sizeof(*d) * 6 + 4096;
  char *json = malloc(cap);
  if (!json)
    return NULL;
  ForgoJsonWriter w;
  forgo_json_writer_init(&w, json, cap);
  write_rules(&w, d);
  /* What can't be read again would be a domain that nobody can use or change */
  char why[128];
  ForgoAuthStoreDomain *again = calloc(1, sizeof(*again));
  int ok = again && forgo_json_writer_ok(&w) &&
           forgo_auth_store_read_rules(again, json, why, sizeof(why)) == 0;
  free(again);
  if (ok)
    return json;
  free(json);
  return NULL;
}
