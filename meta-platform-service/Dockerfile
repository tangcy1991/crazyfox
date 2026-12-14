FROM php:8.6-fpm-alpine3.24

RUN apk upgrade --no-cache \
    && apk add --no-cache \
        curl-dev \
        openssl-dev \
    && docker-php-ext-install pdo_mysql \
    && rm -rf /var/cache/apk/*

RUN printf "expose_php = Off\ndisplay_errors = Off\nlog_errors = On\n" > /usr/local/etc/php/conf.d/security.ini

WORKDIR /var/www/meta-platform-service
COPY composer.json ./
COPY src ./src
COPY public ./public
COPY bin ./bin
COPY database ./database

RUN addgroup -S appgroup && adduser -S appuser -G appgroup \
    && chown -R appuser:appgroup /var/www/meta-platform-service

USER appuser
EXPOSE 9000
CMD ["php-fpm"]
