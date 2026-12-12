# Coverage build: llvm-cov-instrumented harnesses for coverage feedback/reports.
# Run by crs.yaml's `coverage-build` step (builder/compile_coverage).
ARG target_base_image
FROM $target_base_image

# Install libCRS
COPY --from=libcrs . /libCRS
RUN /libCRS/install.sh

COPY crs/crs-finder-parallax/builder/compile_coverage /usr/local/bin/compile_coverage
COPY crs/crs-finder-parallax/builder/prune_build_artifacts /usr/local/bin/prune_build_artifacts

CMD ["compile_coverage"]
