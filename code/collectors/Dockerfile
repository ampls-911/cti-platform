FROM python:3.12.16-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./

# Run as a non-root user: the collectors only need network access and /state
RUN useradd --create-home collector && mkdir -p /state && chown collector /state
USER collector

CMD ["python", "-u", "run.py"]
