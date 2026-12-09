# Keep-alive backup (macOS launchd)

Supabase pauses Free projects that show too little database activity over 7 days. Combus keeps itself awake in two independent ways, so no single agent, quota or machine is a point of failure:

1. **Primary:** the Cloudflare Worker's Cron Trigger calls the function's `/health` every 12 hours (`worker/wrangler.toml`).
2. **Backup (this folder):** a LaunchAgent on a Mac calls `<public base>/health` every 12 hours and at login.

Any agent can also call `GET <public base>/health` on its own schedule: it needs no credentials, returns only `{"ok":true}`, writes one small row (rate-limit counter) so it counts as database activity, and is rate limited per client IP. Normal MCP traffic counts as activity too.

## Files

- `combus-keepalive.sh`: POSIX shell, uses `curl` with a 20 s timeout and 3 retries. Logs one line per run (`<UTC time> ok 200` or `<UTC time> fail <code>`, `000` = no answer) to `~/Library/Logs/combus-keepalive.log`, rotated to `.log.1` at about 100 KB. Nothing else is written; no URL or secret is logged.
- `io.combus.keepalive.plist`: LaunchAgent template, `StartInterval` 43200 (12 h) plus `RunAtLoad`. The URL is passed in the `COMBUS_PUBLIC_URL` environment variable; the script also accepts it as its first argument.
- `test.sh`: offline checks for the script (fake `curl`), run on Linux or macOS.

## Install (per user, no admin rights)

Replace the URL with the Worker origin (the same value as `COMBUS_PUBLIC_URL` on the function).

```sh
URL="https://combus.<your-subdomain>.workers.dev"
mkdir -p ~/.local/bin ~/Library/LaunchAgents ~/Library/Logs
install -m 755 keepalive/combus-keepalive.sh ~/.local/bin/combus-keepalive.sh
~/.local/bin/combus-keepalive.sh "$URL" && tail -1 ~/Library/Logs/combus-keepalive.log   # one manual run first
sed -e "s|__SCRIPT__|$HOME/.local/bin/combus-keepalive.sh|" -e "s|__PUBLIC_URL__|$URL|" \
  keepalive/io.combus.keepalive.plist > ~/Library/LaunchAgents/io.combus.keepalive.plist
plutil -lint ~/Library/LaunchAgents/io.combus.keepalive.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/io.combus.keepalive.plist
```

Check it:

```sh
launchctl print gui/$(id -u)/io.combus.keepalive | grep -E 'state|last exit code|run interval'
launchctl kickstart -k gui/$(id -u)/io.combus.keepalive   # run now
tail -5 ~/Library/Logs/combus-keepalive.log
```

To change the URL, edit the plist, then `bootout` and `bootstrap` again.

## Remove

```sh
launchctl bootout gui/$(id -u)/io.combus.keepalive
rm ~/Library/LaunchAgents/io.combus.keepalive.plist ~/.local/bin/combus-keepalive.sh
rm -f ~/Library/Logs/combus-keepalive.log ~/Library/Logs/combus-keepalive.log.1
```
