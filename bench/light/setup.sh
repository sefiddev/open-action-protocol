#!/usr/bin/env bash
# A cheap WooCommerce host for DCP's lightness test (README «Lightness»), on any Linux box with Docker:
#   bash setup.sh /opt/dcp-light /path/to/sefid-kit
# WordPress (latest), WooCommerce (latest stable), the Sefid plugin (DCP), the doors for UCP, ACP and MCP, 200 products,
# one customer with a saved address. The database password is made here, kept in .env (0600), never printed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dir="${1:?folder}"; kit="${2:?the sefid-kit plugin folder}"
mkdir -p "$dir/html/wp-content/mu-plugins" "$dir/costs"
cp "$here/compose.yml" "$here/nginx.conf" "$here/php.ini" "$here/light-prepend.php" "$dir/"
cd "$dir"
[ -f .env ] || { printf 'DBPW=%s\n' "$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)" > .env; chmod 600 .env; }
set -a; . ./.env; set +a
docker compose up -d
sleep 10
W="docker run --rm --network dcplight_default --volumes-from dcplight-wp-1 --user 82:82 -e WORDPRESS_DB_HOST=db -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=$DBPW -e WORDPRESS_DB_NAME=wp -e HOME=/tmp wordpress:cli-php8.4"
$W wp core install --url=http://127.0.0.1:18600 --title="Light shop" --admin_user=admin --admin_password="$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)" --admin_email=bench@example.com --skip-email
$W wp rewrite structure "/%postname%/" --hard
curl -sL -o /tmp/woo.zip https://downloads.wordpress.org/plugin/woocommerce.latest-stable.zip
rm -rf /tmp/woo && unzip -q /tmp/woo.zip -d /tmp/woo && mv /tmp/woo/woocommerce html/wp-content/plugins/ && rm -rf /tmp/woo /tmp/woo.zip
cp -R "$kit" html/wp-content/plugins/sefid-kit
cp "$here/dcp-light-doors.php" html/wp-content/mu-plugins/
chown -R 82:82 html/wp-content costs
$W wp plugin activate woocommerce sefid-kit
$W wp option update woocommerce_currency IRT
$W wp eval 'for ($i = 1; $i <= 200; $i++) { $p = new WC_Product_Simple(); $p->set_name("Book $i: notes on light protocols"); $p->set_regular_price((string) (100000 + $i * 1000)); $p->set_description(str_repeat("A book about small servers and many requests. ", 8)); $p->set_stock_status("instock"); $p->save(); }'
$W wp user create bench buyer@example.com --role=customer
$W wp eval '$c = new WC_Customer(2); $c->set_billing_phone("09120000000"); $c->set_shipping_first_name("Sam"); $c->set_shipping_last_name("Bench"); $c->set_shipping_address_1("1 Light Street"); $c->set_shipping_city("Tehran"); $c->set_shipping_postcode("1234567890"); $c->set_shipping_country("IR"); $c->save();'
# a shipping zone for the customer's country with a flat rate (DCP §9.3 delivery options and quotes, decision 0256)
$W wp eval '$z = new WC_Shipping_Zone(); $z->set_zone_name("Iran"); $z->add_location("IR", "country"); $z->save(); $id = $z->add_shipping_method("flat_rate"); update_option("woocommerce_flat_rate_" . $id . "_settings", array("title" => "Post", "cost" => "50000", "tax_status" => "none"));'
# a 10% coupon, an expired one, and cross-sells on the first product (DCP §9.3 coupons and related products)
$W wp eval '$c = new WC_Coupon(); $c->set_code("light10"); $c->set_discount_type("percent"); $c->set_amount(10); $c->set_description("Ten percent off"); $c->save(); $e = new WC_Coupon(); $e->set_code("old5"); $e->set_discount_type("percent"); $e->set_amount(5); $e->set_date_expires(time() - 86400); $e->save(); $ids = wc_get_products(array("limit" => 3, "return" => "ids", "orderby" => "ID", "order" => "ASC")); $p = wc_get_product($ids[0]); $p->set_cross_sell_ids(array($ids[1], $ids[2])); $p->save(); file_put_contents(ABSPATH . "first-product.txt", (string) $ids[0]);'
docker compose restart wp
echo "ready: http://127.0.0.1:18600; then: dcp-bench light -base http://127.0.0.1:18600 -dir $dir"
