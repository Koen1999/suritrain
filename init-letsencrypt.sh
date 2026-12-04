#!/bin/sh
# Requests a TLS certificate for SURITRAIN_DOMAIN (see .env) and its subdomains.

cd "$(dirname "$0")" || exit 1

if ! [ -x "$(command -v docker compose)" ]; then
  echo 'Error: docker compose is not installed.' >&2
  exit 1
fi

if ! [ -f .env ]; then
  echo 'Error: .env does not exist. Copy .env.example to .env and adjust it first.' >&2
  exit 1
fi

# Use the same domain name and default as docker-compose.yml.
domain=$(sed -n 's/^SURITRAIN_DOMAIN=//p' .env | tail -n 1 | tr -d "\"' \r")
domain=${domain:-suritrain.teuwen.net}
domains="$domain www.$domain umami.$domain pgadmin.$domain"
rsa_key_size=4096
elliptic_curve="secp384r1"
email="" # Adding a valid address is strongly recommended
staging=0 # Set to 1 if you're testing your setup to avoid hitting request limits

echo "### Stopping all containers ..."
docker compose down
echo

echo "### Clearing certbot directory ..."
docker compose up -d --no-deps nginx certbot && docker compose down -v nginx certbot
echo

echo "### Starting cetbot ..."
docker compose up --force-recreate -d --no-deps certbot
sleep 5
echo

echo "### Creating dummy certificate for $domains ..."
path="/etc/letsencrypt/live/$domain"
docker compose run --rm --entrypoint "\
  mkdir -p $path" certbot
echo
docker compose run --rm --entrypoint "\
  openssl req -x509 -nodes -newkey rsa:2048 -days 1\
    -keyout '$path/privkey.pem' \
    -out '$path/fullchain.pem' \
    -subj '/CN=localhost'" certbot
# nginx also needs the certificate chain to start.
docker compose run --rm --entrypoint "\
  cp $path/fullchain.pem $path/chain.pem" certbot
sleep 5
echo

echo "### Starting nginx ..."
docker compose up --force-recreate -d nginx certbot
sleep 5
echo

echo "### Deleting dummy certificate for $domains ..."
docker compose run --rm --entrypoint "\
  rm -Rf /etc/letsencrypt/live/$domain \
    /etc/letsencrypt/archive/$domain \
    /etc/letsencrypt/renewal/$domain.conf" certbot
echo

echo "### Requesting Let's Encrypt certificate for $domains ..."
# Join the domains to -d args
domain_args=""
for name in $domains; do
  domain_args="$domain_args -d $name"
done

# Select appropriate email arg
case "$email" in
  "") email_arg="--register-unsafely-without-email" ;;
  *) email_arg="--email $email" ;;
esac

# Enable staging mode if needed
if [ $staging != "0" ]; then staging_arg="--staging --debug-challenges"; fi

docker compose run --rm --entrypoint "\
  certbot certonly --webroot -w /var/www/certbot \
    $staging_arg \
    $email_arg \
    $domain_args \
    --rsa-key-size $rsa_key_size \
    --elliptic-curve $elliptic_curve \
    --cert-name $domain \
    --agree-tos \
    --force-renewal \
    --verbose" certbot
sleep 5
echo

echo "### Stopping all containers ..."
docker compose down
echo
