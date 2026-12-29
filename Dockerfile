FROM python:3.12-slim
WORKDIR /srv/mailwatch
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt && useradd -m -u 10001 mailwatch && mkdir /data && chown mailwatch /data
COPY --chown=mailwatch . .
ENV MAILWATCH_CONTAINER=1 MAILWATCH_HOME=/data PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER mailwatch
EXPOSE 5000
CMD ["python", "app.py"]
