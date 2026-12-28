#ifndef FORGO_TPL_H
#define FORGO_TPL_H

#include <stddef.h>

#define FORGO_TPL_MAX_VARS 32

typedef struct {
  const char *key;
  const char *val; /* NULL = "unset" for conditionals */
} ForgoTplVar;

/* Render template into out buffer.
   {{key}}                – substitute val (empty string if key not found)
   {{#if key}}...{{/if}}  – include block only if key is set and non-empty
   {{#unless key}}...{{/unless}} – include block only if key is unset/empty
   Returns bytes written (excluding NUL), or -1 and "" if it doesn't fit. */
int forgo_tpl_render(const char *tpl, const ForgoTplVar *vars, int nvar,
                     char *out, size_t cap);

/* The same, in as much memory as it needs, which the caller frees. NULL if
   there isn't as much. */
char *forgo_tpl_render_new(const char *tpl, const ForgoTplVar *vars, int nvar);

#endif /* FORGO_TPL_H */
