# Wi-Fi Setup Portal

![The user home page, where users manage their Wi-Fi password and certificate](doc/user-home-page.png)

This is a simple Django app for self-service 802.1x authentication. It lets
users manage their own credentials (passwords and certificates) for 802.1X (WPA Enterprise) Wi-Fi authentication. They can:

* Log in with Google (OpenID), which also registers new users, or with their email address and Wi-Fi password.
* Generate a new Wi-Fi password. It replaces the old one, works immediately, and is only shown once. Users can't choose their own, because we don't want to risk that they reuse an important password in our system, or use an insecure password (the NT hashes that RADIUS devices need for authentication are only safe for long random passwords).
* Generate and download an X.509 client certificate (a PKCS#12 file), if a CA is configured.

Passwords are only stored in a FreeRADIUS SQL database, as hashed `NT-Password` rows in the `radcheck` table. The username is the user's email address in lower case.

The source code for this application can be found at: https://github.com/k1ml/captive-portal.git.

Django settings are in `capital/settings.py`. The main "Django app" is called `portal`.

## Getting started

To get started with development:

* [Install PDM](https://pdm-project.org/en/latest/#installation) for your OS.
* git clone https://github.com/marmaladelane/captive-portal
* cd captive-portal
* To install the MySQL client library on a Mac:
  * brew install mysql-client
  * PKG_CONFIG_PATH="$(brew --prefix mysql-client)/lib/pkgconfig" pdm install --frozen-lockfile -G dev -G production
* pdm install -G dev
* export DJANGO_SECRET_KEY=dev DJANGO_DEBUG=true
* pdm run pytest
* pdm run manage.py migrate
* Create a FreeRADIUS database: `sqlite3 radius.sqlite3 < /etc/raddb/mods-config/sql/main/sqlite/schema.sql`
  (the location of `raddb` depends on your OS).
* pdm run manage.py runserver
* Open http://127.0.0.1:8000/portal/ in your browser.

You can also checkout the Django built-in admin system. See the "Admin system" section below.

## Deploying with Docker

You will need Docker with the Compose plugin, a PostgreSQL, MySQL or MariaDB server that contains your FreeRADIUS database
(with FreeRADIUS's own schema already loaded), and a reverse proxy to provide HTTPS.

1. Create a user in the freeradius SQL database for the portal to use. If it's using a MySQL database, you can do something like this:

    ```bash
    mysql -h radius-mysql -U root -p radius
    create user portal identified by '<password>';
    grant select,insert,update,delete on radcheck to portal;
    grant select,insert,update,delete on radreply to portal;
    grant select,insert,update,delete on nas to portal;
    ```

2. Create your settings file, and make it private because it will contain secrets:

    ```bash
    cp .env.example .env
    chmod 600 .env
    ```

3. Edit `.env`. Each setting is explained there. You need to set at least:
   * `DJANGO_SECRET_KEY`: generate one with `openssl rand -hex 32`.
   * `DJANGO_ALLOWED_HOSTS`: the public hostname of the portal.
   * `RADIUS_DB_*`: how to connect to the database server. It must accept connections from the container, so a server on
     the Docker host must listen on more than just localhost. Use `host.docker.internal` as its hostname.
   * `GOOGLE_OAUTH2_*`: the OpenID Connect client ID and secret, and who is allowed to log in.

4. To offer certificates, put the CA's certificate and key in the `ca` directory and set `WIFI_CA_CERT_FILE=/ca/ca.pem` and
   `WIFI_CA_KEY_FILE=/ca/ca.key`. The container runs as user ID 1000, which must be able to read them. On Linux:

    ```bash
    sudo chown -R 1000 ca && sudo chmod 700 ca
    ```

5. Build and start it. It creates or upgrades its own database automatically:

    ```bash
    docker compose up -d --build
    docker compose logs -f
    ```

6. Configure your reverse proxy to forward HTTPS requests to http://127.0.0.1:8000, keeping the original `Host` header. For
   example, with [Caddy](https://caddyserver.com/):

    ```bash
    wifi.example.org {
        reverse_proxy 127.0.0.1:8000
    }
    ```

7. Open `https://<hostname>/portal/`.

After changing `.env`, run `docker compose up -d` again (`restart` doesn't reload it). To upgrade, `git pull` and repeat
step 4.

The portal's own data (accounts, accepted terms and certificate serial numbers) is in SQLite in the `portal-data` volume.
To back it up to the current directory:

```bash
docker compose exec portal python -c "import sqlite3; sqlite3.connect('/data/db.sqlite3').backup(sqlite3.connect('/data/backup.sqlite3'))"
docker compose cp portal:/data/backup.sqlite3 .
```

`docker compose down` keeps this volume, but `docker compose down -v` deletes it.

## Configuration

The Docker container gets these environment variables from `.env`, and so do `pdm run server` (the development server) and `pdm run manage` (for example `pdm run manage migrate`). These two always enable `DJANGO_DEBUG`. Otherwise, such as with `pdm run manage.py`, set them yourself:

| Variable | Purpose |
| --- | --- |
| `DJANGO_SECRET_KEY` | Required. |
| `DJANGO_ALLOWED_HOSTS` | Comma-separated public hostnames of the portal. Required unless debugging. |
| `DJANGO_DEBUG` | Set to `true` for development only. The default is `false`. |
| `DJANGO_DB_PATH` | The portal's own SQLite database. The default is `db.sqlite3`, or `/data/db.sqlite3` in Docker. |
| `GOOGLE_OAUTH2_KEY`, `GOOGLE_OAUTH2_SECRET` | Google OAuth client. Its redirect URI is `https://<host>/social/complete/google-oauth2/`. |
| `GOOGLE_OAUTH2_ALLOWED_DOMAINS`, `GOOGLE_OAUTH2_ALLOWED_EMAILS` | Comma-separated lists of who may log in with Google. **If both are empty, anyone with a Google account can get Wi-Fi credentials.** |
| `RADIUS_DB_ENGINE`, `RADIUS_DB_NAME`, `RADIUS_DB_USER`, `RADIUS_DB_PASSWORD`, `RADIUS_DB_HOST`, `RADIUS_DB_PORT` | The FreeRADIUS database. The engine is a Django one, such as `django.db.backends.postgresql` or `django.db.backends.mysql`. Their drivers are in the Docker image, or run `pdm install -G production`. The default is SQLite, in `radius.sqlite3`. |
| `RADIUS_HOST`, `RADIUS_PORT`, `RADIUS_SECRET` | The RADIUS server itself, and the portal's shared secret. If the host and secret are set, users get a page for testing their credentials. The default port is 1812. See [below](#testing-credentials). |
| `MIKROTIK_GROUPS` | Comma-separated MikroTik user groups that administrators can choose from. The default is `read,write,full`, which are built in to RouterOS. |
| `RADIUS_RESTART_COMMAND` | Command to run after changing RADIUS clients in the admin system, to restart FreeRADIUS. Not run by a shell. If empty, you need to restart it yourself. See [below](#restarting-freeradius-automatically). |
| `WEBSITE_URL` | Your organisation's website, for the "Website" link in the navbar. If empty, the link is hidden. |
| `LOGO_FILE` | The logo in the navbar: the name of an image file in the `static` directory. It's copied into the Docker image, so rebuild it (`docker compose up -d --build`) after adding or changing the file. The default is `logo.svg`. |
| `WIFI_NETWORK_NAME` | What to call the network in the user interface. |
| `WIFI_SSID` | The exact SSID that the network broadcasts. If set, users get a QR code for joining it when they generate a password. Only some Android phones support these codes for 802.1X networks. |
| `RADIUS_CA_CERT_FILE` | PEM file for the CA that signed the RADIUS server's own certificate. If this and `WIFI_SSID` are set, users can download a configuration profile for iPhone, iPad and Mac. It doesn't contain their password. |
| `RADIUS_SERVER_NAMES` | Comma-separated name(s) in the RADIUS server's certificate, which Apple devices will insist on. Essential for security if the CA (above) is a public one. |
| `APPLE_PROFILE_INCLUDE_CA` | Set to `false` to leave the CA out of Apple configuration profiles, if it's a public one that devices already trust. Then `RADIUS_SERVER_NAMES` is required to offer profiles, instead of `RADIUS_CA_CERT_FILE` (which the test page still uses). The default is `true`. |
| `WIFI_CA_CERT_FILE`, `WIFI_CA_KEY_FILE`, `WIFI_CA_KEY_PASSWORD` | PEM files for the CA that signs user certificates, and the key's password if it has one. |

The database user `RADIUS_DB_USER` needs to be able to select, insert, update and delete rows in the `radcheck`, `radreply` and `nas` tables. The app never changes the schema.

## FreeRADIUS

* Enable the `sql` module (link `mods-available/sql` into `mods-enabled`) and set its `dialect`, `driver` and connection
  details to use the same database. The default sites already use it if it's enabled. This is enough for PEAP/MSCHAPv2.
* Make sure that your users' email domains are not defined as a `realm` in `proxy.conf`, otherwise FreeRADIUS will strip the
  domain from the username or try to proxy the request, and logins will fail.
* **Set `copy_request_to_tunnel = yes` in the `peap` section of `mods-available/eap`** (and `ttls`, if you use it). New
  users get a `Service-Type != Login-User` check, which stops them logging in to network devices. It only matches requests
  that have a `Service-Type`, and by default FreeRADIUS doesn't copy it into the tunnel, so without this **new users can't
  use their Wi-Fi password at all**. Your access points must also send a `Service-Type`, normally `Framed-User`.
* For certificates (EAP-TLS), in the `tls-config` section of `mods-available/eap`, set `ca_file` to the CA that signs user
  certificates, and uncomment `check_cert_cn = %{User-Name}` so that users can't claim to be someone else.
* To manage RADIUS clients (access points, switches etc.) in the admin system, set `read_clients = yes` in
  `mods-available/sql`, so that FreeRADIUS loads them from the `nas` table as well as `clients.conf`.

## Testing credentials

![The credential test page, where users can test their Wi-Fi password and certificate](doc/test-password-cert.png)

The "Test" page lets users check that their own Wi-Fi password (PEAP/MSCHAPv2) or certificate (EAP-TLS) works, by logging in to the real RADIUS server as an access point would. To enable it:

1. Register the portal as a RADIUS client on the server, with its own shared secret, either in `clients.conf` or in the [admin system](#radius-clients-nas-devices). Its address is the one that the server sees requests from, which is normally the Docker host's. Restart FreeRADIUS afterwards.
2. Set `RADIUS_HOST` and `RADIUS_SECRET` in `.env`, then run `docker compose up -d --build`.

If `RADIUS_CA_CERT_FILE` is set, the test also checks the server's certificate, and that its name is in `RADIUS_SERVER_NAMES` if that's set. Without it, a test can succeed even if devices would refuse to trust the server.

If the page says that the server didn't respond, check that the firewall allows UDP to that port, that the portal's address is registered as a client, and that the secret is right. FreeRADIUS ignores requests from unknown clients or with the wrong secret. For other problems, the reason is in the portal's log.

The tests use `eapol_test`, which is in the Docker image. For development, it needs to be in your `PATH`. On Debian and Ubuntu, install the `eapoltest` package. Homebrew doesn't have it, so on a Mac you need to build it from source:

```bash
brew install openssl@3
curl -O https://w1.fi/releases/wpa_supplicant-2.11.tar.gz
tar xzf wpa_supplicant-2.11.tar.gz
cd wpa_supplicant-2.11/wpa_supplicant
cat > .config <<EOF
CFLAGS += -I$(brew --prefix openssl@3)/include
LIBS += -L$(brew --prefix openssl@3)/lib
LIBS_p += -L$(brew --prefix openssl@3)/lib
CONFIG_IEEE8021X_EAPOL=y
CONFIG_EAP_MSCHAPV2=y
CONFIG_EAP_TLS=y
CONFIG_EAP_PEAP=y
CONFIG_PKCS12=y
CONFIG_L2_PACKET=none
EOF
sed -i '' 's/-lrt//' Makefile
make eapol_test
cp eapol_test "$(brew --prefix)/bin/"
```

`eapol_test` can only be given the shared secret on its command line, so other users of the same computer could see it while a test is running. Don't reuse another device's secret.

## Shared RADIUS database

If the same RADIUS database is also used for logins to network devices (e.g. switches and routers), take care that adding wi-fi users does not also enable them to login to your devices.

The app creates a `Service-Type != Login-User` check attribute in the RADIUS database for newly registered (social auth) users. This should prevent them from logging into network devices that send `Service-Type: Login-User` in their RADIUS requests. It should not prevent them from authenticating to access the network (using 802.1x).

To change this, use the Django Admin system (see below).

## Admin system

![The Django admin page, where administrators can modify users and NAS devices](doc/django-admin.png)

The Django Admin system can be used to add, remove and modify users. To use it for the first time, you will need to create a super-user:

    docker compose exec portal python manage.py createsuperuser

Then click on Admin in the navbar, or go to the `/admin/` URI.

You will need to login using an account with "Staff status" or "Superuser", which can only be set/changed by another staff/super user.

### Passwords

Every staff/super user has two passwords: a Django password and a wi-fi/RADIUS password (stored in the RADIUS server's SQL database as a hashed NT-Password attribute).

* Accessing the portal requires the wi-fi password, or an OIDC (Google) login.
* Accessing the admin system requires the Django password, or an OIDC (Google) login.
* Changing the wi-fi password can be done from the portal, by clicking the "Generate a new password" button.
* Changing the Django password can be done from the admin system, from Users/<Username>/Password.

| Log in with	| Portal | Admin (staff only) |
| --- | --- | --- |
| Google | Yes | Yes |
| Wi-Fi password | Yes | No |
| Django password	| No | Yes |

Normal wi-fi users have no Django password and cannot login to the admin system until one is created for them (as well as having staff or superuser enabled).

If you have already logged into the portal using your wi-fi password, you will need to login again to access the admin system, and vice versa. If you login using OIDC (Google), you won't have to login again, because it authenticates you to both systems.

Changing a password does not revoke certificates. The serial number of each one is listed in the Django admin system, so
that you can revoke it using your CA's tools and give FreeRADIUS the updated CRL.

Similarly, deactivating or deleting a Django user stops them logging in here, but doesn't remove their Wi-Fi access. Delete
their rows from `radcheck` and `radreply`, and revoke their certificates as well.

### Authorization

The "Change user" form can also be used to toggle the "Login enabled" checkbox, which allows them to login to network devices (e.g. switches and routers). Ticking the box changes the operator on the `Service-Type` attribute from `!=` to `:=`, so that it matches login attempts. It does not affect whether they can login to the portal or the admin system.

It can also be used to set (or delete) the user's `Mikrotik-Group` attribute in the `radreply` table, which controls how much access users will have when they log into a Mikrotik router using their RADIUS account. You can configure the dropdown options (to match your Mikrotik groups) with the `MIKROTIK_GROUPS` setting.

### Disabling a user's Wi-Fi access

The "Change user" form can also be used to stop a user from accessing the Wi-Fi network. To do this, tick "Wi-Fi access disabled". This deletes their existing password from `radcheck`, and the portal tells them that their access is disabled instead of allowing them to generate a new password or certificate. You can add a message to explain why.

Ticking the box doesn't disconnect devices that are already online, or revoke existing certificates. The user can still connect with those until you revoke them (see [Passwords](#passwords) above).

Unticking the box lets them generate a new password or certificate, but doesn't restore the old password.

### RADIUS clients (NAS devices)

Every device that sends requests to the RADIUS server, such as an access point, switch or router, must be registered with it and have a shared secret. To add, change or remove them in the `nas` table, click "NAS devices (RADIUS clients)". This needs `read_clients = yes` (see [FreeRADIUS](#freeradius) above).

**FreeRADIUS only reads this table when it starts, so you need to restart it after making changes**, unless you set up the portal to do it (see below). Shared secrets are stored unencrypted, because FreeRADIUS needs them, but the admin system never shows them. To keep the current one when changing a device, leave it blank.

### Restarting FreeRADIUS automatically

The portal can run a command each time you add, change or delete a RADIUS client (NAS device). For example, to restart it on another host using an SSH key that can't do anything else:

1. On the Docker host, create the key, and get the RADIUS server's host key. Check that its fingerprint is right:

    ```bash
    mkdir ssh
    ssh-keygen -t ed25519 -N '' -f ssh/id_ed25519
    ssh-keyscan radius.example.org > ssh/known_hosts
    ssh-keygen -lf ssh/known_hosts
    sudo chown -R 1000 ssh && sudo chmod 700 ssh
    ```

2. On the RADIUS server, create a user called `radius-restart`, and allow it to restart the service by running `visudo -f /etc/sudoers.d/radius-restart` and adding this line. The service might be called `radiusd` instead:

    ```
    radius-restart ALL=(root) NOPASSWD: /usr/bin/systemctl restart freeradius
    ```

3. Add the public key to that user's `~/.ssh/authorized_keys`, with these restrictions:

    ```
    restrict,command="sudo /usr/bin/systemctl restart freeradius" ssh-ed25519 AAAA... portal
    ```

4. Test that it works, without asking for a password:

    ```
    ssh -T -i ssh/id_ed25519 radius-restart@radius.example.org
    ```

4. Set the command in `.env`, then run `docker compose up -d --build`:

    ```bash
    RADIUS_RESTART_COMMAND=ssh -i /ssh/id_ed25519 -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile=/ssh/known_hosts radius-restart@radius.example.org
    ```

The command has 20 seconds to finish. If it fails, your changes are still saved, the admin system shows an error, and the reason is in the portal's log (`docker compose logs`).

## Certificates

If you use a LetsEncrypt (certbot) certificate, don't copy `chain.pem` into the `ca` directory or set `RADIUS_CA_CERT_FILE` to point to it, because it doesn't include ISRG Root X1 which is needed to anchor the trust chain. Download and add the X1 and X2 certificates explicitly:

```bash
curl https://letsencrypt.org/certs/isrgrootx1.pem \
  https://letsencrypt.org/certs/isrg-root-x2.pem > ca/letsencrypt-x1.pem
```

And set `RADIUS_CA_CERT_FILE` to `/ca/letsencrypt-x1.pem` (the path inside the container). Be sure to set `RADIUS_SERVER_NAMES` to a name in your own unique LetsEncrypt certificate too.

Apple devices already trust these CAs, so you can also set `APPLE_PROFILE_INCLUDE_CA=false` to leave them out of the configuration profile. Devices then identify your RADIUS server only by its name.
