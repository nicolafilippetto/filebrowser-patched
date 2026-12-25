# File Browser, security maintenance fork

> [!IMPORTANT]
>
> This is an **unofficial** fork of [File Browser](https://github.com/filebrowser/filebrowser), which was archived in September 2026. It is not affiliated with or endorsed by its authors.
>
> It only receives security and bug fixes, and what helps to keep it safe, such as the [activity log](#activity-log) and [two-factor authentication](#two-factor-authentication). It is maintained on a best-effort basis, without any guarantee.

File Browser provides a file managing interface within a specified directory and it can be used to upload, delete, preview and edit your files.

## Replacing the official image

The paths, user, port and database are those of the official `v2.63.23` image, so only the image name has to change:

| Official | This fork |
| -------- | --------- |
| `filebrowser/filebrowser:latest` | `ghcr.io/nicolafilippetto/filebrowser-patched:latest` |
| `filebrowser/filebrowser:s6` | `ghcr.io/nicolafilippetto/filebrowser-patched:latest-s6` |

Users, permissions, rules and shares are kept, and the official image can still open the database afterwards. Back it up first anyway. Everybody has to log in once after the upgrade.

Versions are numbered `YEAR.MONTH.RELEASE`, such as `2026.12.1`, so that they cannot be mistaken for the official ones and show how recent the last fixes are. All of them are based on the official 2.63.23.

To build it yourself: `docker build -t filebrowser .`, adding `--target s6` for the s6 variant.

## What is different

Fixed, on top of `v2.63.23`:

- The eight advisories published after the last upstream release: [GHSA-39cx-23x9-5c8p](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-39cx-23x9-5c8p), [GHSA-448h-jr2h-3vhp](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-448h-jr2h-3vhp), [GHSA-c4fr-5f24-4wrj](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-c4fr-5f24-4wrj), [GHSA-7w29-q235-57m9](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-7w29-q235-57m9), [GHSA-8q5j-8wcr-8v2v](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-8q5j-8wcr-8v2v), [GHSA-r6pg-pg54-rcr5](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-r6pg-pg54-rcr5), [GHSA-m8v4-4w34-rrvf](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-m8v4-4w34-rrvf) and [GHSA-4r8p-gqj2-mwgm](https://github.com/filebrowser/filebrowser/security/advisories/GHSA-4r8p-gqj2-mwgm).
- Sessions ([#5216](https://github.com/filebrowser/filebrowser/issues/5216)): logging out, changing the password or deleting the user now ends them on the server.
- Listing shares crashed when several of them had expired.
- The preview of a crafted image, or even of a large TIFF, could use up all the memory of the server and stop it.
- Nothing limited the attempts at guessing a password. See [below](#login-attempts).
- Anyone could make up the address in the log, or add lines to it, and so have `fail2ban` block somebody else. If you use it, update its [filter](docs/deployment.md#fail2ban) as well.
- Rules and the permission to download are also enforced where the files are opened, and not only in each page that uses them. Without the permission to download, opening a file says so instead of showing an empty editor.
- The interface had no Content-Security-Policy. With the one it has now, scripts that are not part of File Browser do not run, not even from an uploaded file, and nothing is loaded from other sites. This includes the images of a Markdown file, which would tell their author who opened it. The editor loaded its languages from a public CDN: they are now in the image.
- Dependencies with known vulnerabilities. The abandoned library that resized the images was replaced.

Which changes this behavior:

- **Running commands was removed**: the interactive shell and the hooks before and after each event, [unsafe by design](https://github.com/filebrowser/filebrowser/issues/5199) and off by default. The options about them are accepted and ignored, and what was configured stays in the database, in case you go back. The only program that File Browser still starts is the one of the [`hook` authentication](docs/authentication.md), if you choose it from the command line.
- A symbolic link to a path that a rule denies is denied too, and not listed.
- Deleting, moving or renaming a shared file removes its share. Its link stopped working before as well, but came back to life with the next file of that name.
- Subtitles over 10 MiB are not converted.

## Login attempts

These failed attempts are allowed every 15 minutes. After that, the answer is `429 Too Many Requests` even if the password is right:

- 10 from the same address on the same user or share.
- 100 from the same address, whatever they are for.
- 100 on the same user or share, whatever the address. Addresses that logged in successfully before are exempt, so that nobody can lock a user out.

Restarting File Browser resets the counters. They apply to users with a password and to password-protected shares, but not to `proxy` authentication.

Behind a reverse proxy, it has to send the address of the client in `X-Forwarded-For`, or everybody shares the same limits. The header is only trusted when the proxy connects from a private address. See the [example for nginx](docs/deployment.md#behind-nginx).

## Two-factor authentication

Besides the password, a user can be asked for the 6-digit code that an app on their phone shows, such as Google Authenticator, Microsoft Authenticator or Aegis. It is optional and off until somebody turns it on:

- Users do it for themselves in *Settings → Profile Settings*, except those who are not allowed to change their password, as these are usually shared accounts.
- Administrators can require it for a user in *Settings → User Management*. Whoever does not have it yet is logged out, and sets it up at the next login. The list of users tells who has it.

Setting it up gives 10 recovery codes, each good for one login without the phone. Without those either, an administrator can reset it from the page of the user. If no administrator can log in, stop File Browser and run `filebrowser users reset2fa <username>` with the same `--database`, such as:

```sh
docker compose stop filebrowser
docker compose run --rm --entrypoint filebrowser filebrowser users reset2fa admin --database /database/filebrowser.db
docker compose up -d filebrowser
```

Good to know:

- After 5 wrong codes on a user, the next ones are refused for up to 15 minutes.
- The clock of the server has to be right, within half a minute.
- It applies to logins with a password, and not to `proxy` and `hook` authentication nor to shares.
- The official image ignores it: going back to it means logging in with only the password.
- The secrets of the apps are in the database, so keep its backups safe. `users export` leaves them out.

## Activity log

Administrators can see and search who did what in *Settings → Activity Log*: logins, also the failed ones, uploads, downloads, files opened, changed, moved or deleted, shares and their visitors, and changes to the users and the settings. Each event has its time, user, address and result.

Events are kept for 180 days. To change it, set the number of days in `FB_AUDIT_RETENTION_DAYS`. Anything less than 30 is ignored, and the default is used instead:

```yaml
environment:
  - FB_AUDIT_RETENTION_DAYS=365
```

They are in a file of their own next to the database: `filebrowser.audit.db` for `filebrowser.db`. Good to know:

- Only what goes through File Browser is there, and not what scripts or other programs do on the same files.
- Nobody can change it or delete it from the interface, but whoever has access to the files of the server can.
- Opening the same file again within 5 minutes is recorded once, as playing a video or resuming a download makes many requests. Browsing directories and their thumbnails is not recorded.
- The name typed in a failed login is not kept if there is no such user, as people type their password there by mistake.
- It has the names and addresses of people, so check which rules on privacy apply to you.
- If it cannot be opened, File Browser works without it. Both the page and the console say so.

If the console says `permission denied`, the user of the container can write to the database but not create files next to it. Create the file for it, with the path and the user you use, and restart the container:

```sh
sudo install -o 1000 -g 1000 -m 640 /dev/null /path/to/database/filebrowser.audit.db
```

## Known limitations

- A renewed token does not invalidate the previous one, which lasts until it expires (2 hours by default) unless the user logs out.
- Uploads are not scanned.
- If it is reachable from the internet, put it behind a reverse proxy with TLS, or a VPN.
- Run it unprivileged, with only the directory to serve mounted, and keep backups.

## Documentation

How to install, configure and build this project is in [`docs`](docs) and [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilities can be reported as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE) © File Browser Contributors. The files changed by this fork are those that differ from upstream commit `833d9088`, as shown by the git history.
