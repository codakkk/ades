# DSS oracle harness image. The DSS version is pinned in pom.xml (dss.version) and dss_version.txt.
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src src
RUN mvn -B -q package -DskipTests
# The DSS default policy shipped in the pinned jar, and a variant with revocation
# availability ignored (our "no-revocation" policy: revocationDataAvailable = ignore), and one
# with a maximum revocation freshness of one day ("max-freshness-1d"), and
# with TimestampDelay failing beyond 1 or 365 days ("timestamp-delay-1d", "timestamp-delay-365d").
RUN mkdir -p /out/policy \
 && mkdir /tmp/pj \
 && (cd /tmp/pj && jar xf /src/target/lib/dss-policy-jaxb-*.jar policy/constraint.xml) \
 && cp /tmp/pj/policy/constraint.xml /out/policy/default.xml \
 && sed -e 's/<RevocationDataAvailable Level="[A-Z]*"/<RevocationDataAvailable Level="IGNORE"/' \
        -e 's/<AcceptableRevocationDataFound Level="[A-Z]*"/<AcceptableRevocationDataFound Level="IGNORE"/' \
        /out/policy/default.xml > /out/policy/no-revocation.xml \
 && ! cmp -s /out/policy/default.xml /out/policy/no-revocation.xml \
 && sed -e 's/<RevocationFreshness Level="[A-Z]*" Unit="DAYS" Value="0"/<RevocationFreshness Level="FAIL" Unit="DAYS" Value="1"/' \
        /out/policy/default.xml > /out/policy/max-freshness-1d.xml \
 && ! cmp -s /out/policy/default.xml /out/policy/max-freshness-1d.xml \
 && for d in 1 365; do \
      sed -e "s/<TimestampDelay Level=\"[A-Z]*\" Unit=\"DAYS\" Value=\"0\"/<TimestampDelay Level=\"FAIL\" Unit=\"DAYS\" Value=\"$d\"/" \
        /out/policy/default.xml > /out/policy/timestamp-delay-${d}d.xml \
      && ! cmp -s /out/policy/default.xml /out/policy/timestamp-delay-${d}d.xml; \
    done

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /src/target/dss-oracle-0.1.0.jar /app/
COPY --from=build /src/target/lib /app/lib
COPY --from=build /out/policy /app/policy
COPY dss_version.txt /app/dss_version.txt
# Offline by design: run with --network none.
ENTRYPOINT ["java", "-cp", "/app/dss-oracle-0.1.0.jar:/app/lib/*", "oracle.Oracle"]
