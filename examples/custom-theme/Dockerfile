# Example: extend the base image to override individual assets.
# The overlay filesystem serves these on-disk files in place of the embedded
# defaults; untouched files keep using the defaults.
FROM hydra-sql-go:dev

# Override the stylesheet, the French catalog, and the login template.
COPY style.css         /app/web/static/style.css
COPY messages.fr.json  /app/translations/messages.fr.json
COPY login.html.tmpl   /app/web/templates/login.html.tmpl
