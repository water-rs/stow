SELECT hex(key) AS key, mask FROM published WHERE
{% for _ in 0..count %}{% if !loop.first %} OR {% endif %}(slice = ? AND key = unhex(?)){% endfor %}
