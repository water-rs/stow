<!-- stow-watchdog:incident -->
<!-- stow-watchdog:disabled{% if !disabled.is_empty() %} {{ disabled|join(",") }}{% endif %} -->
<!-- stow-watchdog:alerted{% if !alerted.is_empty() %} {{ alerted|join(",") }}{% endif %} -->
## stow watchdog — {{ now }} UTC{% if dry_run %} (dry run){% endif %}

Breaching signals, observed against threshold:

| signal | window | observed | threshold | effect |
| --- | --- | --- | --- | --- |
{% for breach in breaches -%}
| `{{ breach.id }}` — {{ breach.label }} | {{ breach.window }} | {{ breach.observed }} | {{ breach.threshold }} | {{ breach.effect }} |
{% endfor %}
{% for breach in breaches -%}
{% if !breach.evidence.is_empty() %}
- `{{ breach.id }}`:
  {% for line in breach.evidence -%}
  - {{ line }}
  {% endfor %}
{% endif -%}
{% endfor %}

{% if !actions.is_empty() %}
Breaker actions this run:
{% for action in actions -%}
- {{ action }}
{% endfor %}
{% else %}
No breaker action (alert-only signals breach, or nothing was applicable).
{% endif %}

{% if !failures.is_empty() %}
Watchdog partial failures:
{% for failure in failures -%}
- {{ failure }}
{% endfor %}
{% endif %}

The watchdog does not un-trip on its own — recovery is manual, one step:
`stow-admin watchdog clear` re-enables the disabled workflows, then lifts the
scheduler's dispatch freeze if engaged.
