## Self-Registration (Signup)

File Browser allows you to enable user self-registration (signup). This can be enabled via **Settings → Global Settings**, or with `filebrowser config set --signup`. Self-registered users inherit the configured **user defaults**, including the scope.

> [!WARNING]
>
> By default, the user scope is the server's root, so a self-registered user could read,
> modify, and delete every file File Browser serves. To prevent this, either:
>
> a. Enable `createUserDir` so each user gets their own directory; or
> b. If users are meant to share files, set the default scope to something other than the root.

## Behind nginx

If File Browser can be reached from the internet, put a reverse proxy that takes care of HTTPS in front of it. This is an example for nginx running on the same host. Replace the name, the certificate and the port with yours.

```nginx
server {
    listen 80;
    server_name files.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name files.example.com;

    ssl_certificate     /etc/nginx/certs/files.example.com.crt;
    ssl_certificate_key /etc/nginx/certs/files.example.com.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;

        # The default of 1 MB is less than an upload chunk (10 MB).
        client_max_body_size 0;

        # Pass large files through instead of writing them to disk first.
        proxy_request_buffering  off;
        proxy_max_temp_file_size 0;

        proxy_read_timeout 10m;
        proxy_send_timeout 10m;
    }
}
```

- **`X-Forwarded-For` is required.** It is how File Browser tells clients apart to [limit login attempts](../README.md#login-attempts). Without it, everybody seems to connect from the address of nginx and shares the same limits.
- **Do not leave a way around nginx.** With Docker, publish the port on the host only, with `127.0.0.1:8080:8080` instead of `8080:8080`. If nginx runs on another machine, let only that one connect to the port with a firewall. nginx has to connect from a private address, or the header is ignored.
- **If there is another proxy or a CDN in front of nginx**, set up its [`real_ip` module](https://nginx.org/en/docs/http/ngx_http_realip_module.html) so that `$remote_addr` is the address of the visitor.

To check it, log in with a wrong password and look at the log of File Browser. The line has to end with your address, not the one of nginx:

```
/api/login: 403 203.0.113.5 <nil>
```

## Fail2ban

File Browser [limits login attempts](../README.md#login-attempts) by itself. To also block the addresses they come from, you can use something like [fail2ban](https://github.com/fail2ban/fail2ban), which takes care of that by tracking the logs of your File Browser instance. For more information on how fail2ban works, please refer to their [wiki](https://github.com/fail2ban/fail2ban/wiki).

### Filter Configuration

An example filter configuration targeted at matching File Browser's logs.

```ini
[INCLUDES]
before = common.conf

[Definition]
datepattern = ^%%Y/%%m/%%d %%H:%%M:%%S
failregex   = ^\s*/api/login(?:/2fa)?: 403 <HOST> <nil>$
```

### Jail Configuration

An example jail configuration. You should fill it with the path of the logs of File Browser, as well as the port where it is running at.

```ini
[filebrowser]

enabled = true
port = [your_port]
filter = filebrowser
logpath = [your_log_path]
maxretry = 10
bantime = 10m
findtime = 10m
banaction = iptables-allports
banaction_allports = iptables-allports
```
