# CodeQL build: traces the project compile to produce a CodeQL database for
# semantic queries (data-flow / taint / call graphs). Run by crs.yaml's `codeql-build` step.
ARG target_base_image
ARG crs_version=dev
# cull-core's home (/opt/cull), the CodeQL bundle and crs-trace's compiled
# questions come from the cull bundle (oss-crs/build.hcl,
# cull-bundle.Dockerfile), fetched once per host in the prepare phase.
FROM parallax-crs-cull-bundle:${crs_version} AS cull-bundle

FROM $target_base_image
COPY --from=cull-bundle /opt/codeql /opt/codeql
COPY --from=cull-bundle /root/.codeql /root/.codeql
COPY --from=cull-bundle /opt/cull /opt/cull
RUN /opt/codeql/codeql --version
ENV PATH="/opt/codeql:${PATH}"

# Install libCRS
COPY --from=libcrs . /libCRS
RUN /libCRS/install.sh

# cull-core ranks bug candidates from the same database at the end of
# compile_codeql, offline, from the home the bundle fetched. cull installs from
# the bundle's wheelhouse with --no-index: no network access for cull after
# prepare. A failed install or an incomplete home fails this image.
COPY --from=cull-bundle /opt/cull-wheelhouse /tmp/cull-wheelhouse
RUN (python3 -m pip install --no-cache-dir --no-index --find-links /tmp/cull-wheelhouse cull-core \
       || python3 -m pip install --no-cache-dir --break-system-packages --no-index --find-links /tmp/cull-wheelhouse cull-core) \
    && rm -rf /tmp/cull-wheelhouse \
    && cull version --json
ENV CULL_CODEQL_HOME=/opt/codeql \
    CULL_HOME=/opt/cull
RUN cull check --offline --strict

COPY crs/crs-finder-parallax/builder/compile_codeql /usr/local/bin/compile_codeql

CMD ["compile_codeql"]
