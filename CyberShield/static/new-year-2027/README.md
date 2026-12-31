# Happy New Year 2027 popup

This is a self-contained, temporary celebration module for the Cyber Shield
homepage. Its files live only in `static/new-year-2027/`; the homepage receives
one optional loader from Django and the module does not change application
routes, data, authentication, or admin behavior.

## Enable or disable

Set `NEW_YEAR_POPUP_ENABLED` in the deployment environment:

```text
NEW_YEAR_POPUP_ENABLED=true
```

Set it to `false` to disable the popup. The setting defaults to `true` in
`cybershield_site/settings.py`. The loader also stops including the module at
**January 8, 2027, 12:00 AM IST** (January 7, 2027, 18:30 UTC), even if the
setting remains enabled. The browser independently applies the same cutoff.

The popup is displayed once per browser tab session using `sessionStorage`.
It appears 1.5 seconds after the browser's `load` event, so it does not delay
initial page loading. It is a compact, viewport-centered card; closing it with
the close control, Escape, the backdrop, or Explore Website will not navigate
away or show it again in that session.

## Permanently remove

1. Remove the `static/new-year-2027/` folder.
2. Optionally remove `NEW_YEAR_POPUP_ENABLED` from `.env.example` and
   `render.yaml`, and remove its setting and guarded loader from Django settings
   and `cybershield_site/urls.py`.

The homepage checks that both module files exist before adding the loader. If
the folder is removed first, Django serves the normal homepage without a
popup asset request. The remaining configuration can then be removed as
cleanup; the rest of the site does not depend on these assets.
