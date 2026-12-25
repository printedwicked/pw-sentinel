# The hub: PHP 8.3 + Apache with pdo_mysql and sodium, Sentinel prepended to every request.
FROM php:8.3-apache
RUN docker-php-ext-install pdo_mysql \
 && a2enmod rewrite headers \
 && sed -i 's/AllowOverride None/AllowOverride All/' /etc/apache2/apache2.conf \
 && printf 'auto_prepend_file=/var/www/html/includes/sec/seclog.php\nexpose_php=Off\n' > /usr/local/etc/php/conf.d/sentinel.ini \
 && mkdir -p /var/cache/sentinel && chown www-data:www-data /var/cache/sentinel
