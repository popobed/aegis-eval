FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
COPY . .
RUN gcc -std=c11 -O3 -Wall -Wextra -Werror -pedantic src/aegis_eval.c -o aegis_eval && ./aegis_eval --test
EXPOSE 8080
CMD ["python3", "runner/live_cockpit.py"]
