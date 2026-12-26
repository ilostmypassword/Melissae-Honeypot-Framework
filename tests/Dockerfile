FROM melissae-tests-api

USER root
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pytest==9.2.0 requests
USER apiuser

WORKDIR /repo/tests
ENTRYPOINT ["python", "-m", "pytest"]
