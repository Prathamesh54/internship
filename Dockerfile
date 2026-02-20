ARG TARGET_DIR="/app"
ARG PY_VERSION="3.12"
ARG USER_ID=1000
ARG GROUP_ID=1000
FROM python:${PY_VERSION}-alpine3.19 AS python-alpine

RUN apk update cache  \
    && apk add --upgrade expat \
    && apk cache clean
RUN pip install -U pip
RUN apk add --no-cache \
    libstdc++ \
    libpq

FROM python-alpine AS build-image
ARG TARGET_DIR

RUN apk add gcc musl-dev libffi-dev postgresql-dev && apk cache clean


# Set environment variables for Nexus credentials
ENV NEXUS_USERNAME=pypi-proxy
ENV NEXUS_PASSWORD=pypi-proxy

# Set up pip to use the Nexus repository as the index URL
#RUN pip config set global.index-url https://$NEXUS_USERNAME:$NEXUS_PASSWORD@nxs.softlinkweb.com/repository/pypi-proxy/

COPY ./requirements.txt /tmp/temp_requirements.txt
COPY ./src/core/requirements.txt /tmp/requirements.txt
RUN echo "" >> /tmp/requirements.txt && cat /tmp/temp_requirements.txt >> /tmp/requirements.txt
RUN pip install --target ${TARGET_DIR} --no-cache-dir -r /tmp/requirements.txt


WORKDIR ${TARGET_DIR}

FROM python-alpine

ARG TARGET_DIR
ARG PY_VERSION
ARG USER_ID
ARG GROUP_ID
ENV SERVICE_NAME=form_management

COPY --from=build-image ${TARGET_DIR} /usr/local/lib/python${PY_VERSION}/site-packages/
COPY --from=build-image ${TARGET_DIR}/bin/uvicorn /usr/bin/
RUN mkdir -p /var/log/fastapi

# Create a group and user
RUN addgroup -S -g ${USER_ID} appgroup && adduser -S -g ${USER_ID} appuser -G appgroup
RUN chown appuser:appgroup /var/log/fastapi
# Tell docker that all future commands should run as the appuser user
USER appuser

COPY ./src/  /src

WORKDIR /src
EXPOSE 9090

CMD ["uvicorn" , "main:app", "--host", "0.0.0.0", "--port", "9090", "--reload"]
