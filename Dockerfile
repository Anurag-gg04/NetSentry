# Build from the Git repository root: docker build -t netsentry:2.0 .
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /app
COPY NetSentry/pom.xml ./pom.xml
COPY NetSentry/src ./src
RUN mvn -B -ntp clean verify

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /app/target/netsentry.jar /app/app.jar
ENV NETSENTRY_HOST=0.0.0.0
ENV NETSENTRY_DATA_DIR=/data/netsentry
VOLUME ["/data/netsentry"]
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar", "web"]
