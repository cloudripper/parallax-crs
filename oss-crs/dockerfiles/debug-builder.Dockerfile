# Debug build: harnesses with the run's sanitizer, compiled with -O0 -g3
# -gdwarf-4 -fno-omit-frame-pointer -fno-inline for clean stacks under gdb. Run by crs.yaml's `debug-build` step.
ARG target_base_image
FROM $target_base_image

# Install libCRS
COPY --from=libcrs . /libCRS
RUN /libCRS/install.sh

COPY crs/crs-finder-parallax/builder/compile_debug /usr/local/bin/compile_debug

CMD ["compile_debug"]
