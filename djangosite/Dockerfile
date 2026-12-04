FROM ubuntu:26.04
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        apt-utils \
        build-essential \
        ca-certificates \
        curl \
        gcc \
        git \
        gnupg \
        libssl-dev \
        libffi-dev \
        libpcre2-dev \
        nano \
        nodejs \
        npm \
        python3 \
        python3-dev \
        python3-pip \
        python3-venv \
        software-properties-common \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

RUN add-apt-repository ppa:oisf/suricata-stable \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        suricata \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir /djangosite
WORKDIR /djangosite

RUN mkdir /nginx

RUN mkdir /venv
RUN python3 -m venv /venv
RUN /venv/bin/python3 -m pip install --upgrade --prefer-binary --compile pip \
    && /venv/bin/python3 -m pip install --upgrade --prefer-binary --compile \
    setuptools \
    wheel \
    && /venv/bin/python3 -m pip cache purge
ENV PYTHONUNBUFFERED=1

ADD requirements.txt /djangosite/
RUN /venv/bin/python3 -m pip install --prefer-binary --compile -r requirements.txt \
    && /venv/bin/python3 -m pip cache purge


# Installed outside /djangosite, because Docker Compose mounts the source code over that directory.
# The scripts in package.json use NODE_MODULES to build the styles when the container starts.
WORKDIR /npm
ADD package.json package-lock.json /npm/
# Installs exactly the versions in package-lock.json, see "Updating frontend dependencies" in CONTRIBUTING.md.
RUN npm ci --omit=dev \
    && npm cache clean --force
ENV NODE_MODULES=/npm/node_modules
WORKDIR /djangosite

RUN useradd -ms /bin/bash uwsgi
RUN usermod -aG www-data uwsgi
RUN usermod -aG suricata uwsgi
RUN chown uwsgi:www-data -R .

ADD . /djangosite/

RUN mkdir -m ugo+rw /djangosite_dynamic
RUN chown uwsgi:www-data -R /djangosite_dynamic

RUN mkdir /djangosite_data
RUN mkdir -m ugo+rw /djangosite_data/logs
RUN chown uwsgi:www-data -R /djangosite_data

EXPOSE 8080/tcp
VOLUME ["/djangosite", "/djangosite_dynamic", "/djangosite_data"]
ENTRYPOINT ["/bin/sh", "/djangosite/entrypoint.sh"]
