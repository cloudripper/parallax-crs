# Fuzzing build: the target's own harnesses with the run's sanitizer, plus the
# post-build source tree. Run by crs.yaml's `build` step (builder/compile_target).
ARG target_base_image
FROM $target_base_image

# Install libCRS
COPY --from=libcrs . /libCRS
RUN /libCRS/install.sh

COPY crs/crs-finder-parallax/builder/compile_target /usr/local/bin/compile_target
COPY crs/crs-finder-parallax/builder/prune_build_artifacts /usr/local/bin/prune_build_artifacts

CMD ["compile_target"]
