# AFL++ build: AFL-instrumented harnesses (OSS-Fuzz FUZZING_ENGINE=afl) for the
# runner's optional afl-fuzz path (crs/tools/afl.py). oss-crs/crs.yaml does not
# build it; to use it, add a target_build_phase step named `afl-build` with
# this Dockerfile and output `afl` (crs/tools/common.py downloads it to
# /work/afl-build).
# The AFL++ toolchain ships in the OSS-Fuzz base-builder, so no extra install.
ARG target_base_image
FROM $target_base_image

# Install libCRS
COPY --from=libcrs . /libCRS
RUN /libCRS/install.sh

# Not named `compile_afl` — OSS-Fuzz's `compile` sources
# `compile_${FUZZING_ENGINE}` (i.e. `compile_afl`), so that name self-recurses.
COPY crs/crs-finder-parallax/builder/build_afl /usr/local/bin/build_afl

CMD ["build_afl"]
