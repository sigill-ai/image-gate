package ai.sigill.gate;

import eu.europa.esig.dss.model.tsl.LOTLInfo;
import eu.europa.esig.dss.model.tsl.TLInfo;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.service.http.commons.CommonsDataLoader;
import eu.europa.esig.dss.service.http.commons.FileCacheDataLoader;
import eu.europa.esig.dss.spi.client.http.IgnoreDataLoader;
import eu.europa.esig.dss.spi.tsl.TrustedListsCertificateSource;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.tsl.function.GrantedTrustAnchorPeriodPredicate;
import eu.europa.esig.dss.tsl.function.OfficialJournalSchemeInformationURI;
import eu.europa.esig.dss.tsl.job.TLValidationJob;
import eu.europa.esig.dss.tsl.source.LOTLSource;
import eu.europa.esig.dss.tsl.sync.ExpirationAndSignatureCheckStrategy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * The EU trusted lists, loaded and checked by EU DSS: the EU's list of trusted lists, whose signature must verify
 * against the Commission's signing certificates this gate carries, and every national list it points to. A list
 * whose signature does not verify, or that has expired, is left out.
 * <p>
 * Only qualified services are taken from the lists, and only for the periods in which they were granted: CAs for
 * qualified certificates, qualified timestamp authorities, and the OCSP responders of those CAs. Everything else a
 * list carries (withdrawn services, non-qualified CAs and timestamp authorities) is no trust anchor here.
 * <p>
 * The lists live in a directory. {@code refresh(true)} fetches them into it; {@code refresh(false)} only reads what
 * is there, so a site without a network path can be handed a directory filled elsewhere.
 */
final class TrustedLists {
    static final String LOTL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml";
    // The Official Journal notice the list of lists names as the announcement of its signers. DSS wants it to find
    // the chain of earlier lists ("pivots") when the Commission changes signer.
    static final String OFFICIAL_JOURNAL = "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=uriserv:OJ.C_.2019.276.01.0001.01.ENG";

    private static final String TYPE = "http://uri.etsi.org/TrstSvc/Svctype/";
    private static final Set<String> QUALIFIED_SERVICES = Set.of(TYPE + "CA/QC", TYPE + "TSA/QTST", TYPE + "Certstatus/OCSP/QC");

    private final Path dir;
    private final boolean acceptExpired;
    private final CommonTrustedCertificateSource signers = new CommonTrustedCertificateSource();
    private volatile TrustedListsCertificateSource source = new TrustedListsCertificateSource();
    private volatile List<String> notFetched = List.of();

    /** @param acceptExpired tests only: keep lists whose next update has passed (a fixture cannot be refreshed) */
    TrustedLists(Path dir, boolean acceptExpired) throws IOException {
        this.dir = Files.createDirectories(dir);
        this.acceptExpired = acceptExpired;
        try (InputStream in = TrustedLists.class.getResourceAsStream("/eu-lotl-signers.pem")) {
            for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in))
                signers.addCertificate(new CertificateToken((X509Certificate) c));
        } catch (CertificateException e) {
            throw new IOException("the bundled list-of-lists signer certificates are unreadable: " + e.getMessage());
        }
    }

    private TLValidationJob job(TrustedListsCertificateSource into, ExecutorService pool) {
        LOTLSource lotl = new LOTLSource();
        lotl.setUrl(LOTL);
        lotl.setCertificateSource(signers);
        lotl.setSigningCertificatesAnnouncementPredicate(new OfficialJournalSchemeInformationURI(OFFICIAL_JOURNAL));
        lotl.setPivotSupport(true);
        lotl.setTrustServicePredicate(s -> s.getServiceInformation() != null
            && QUALIFIED_SERVICES.contains(s.getServiceInformation().getServiceTypeIdentifier()));
        lotl.setTrustAnchorValidityPredicate(new GrantedTrustAnchorPeriodPredicate());

        FileCacheDataLoader online = new FileCacheDataLoader(new CommonsDataLoader());
        online.setFileCacheDirectory(dir.toFile());
        online.setCacheExpirationTime(0);    // always fetch; the directory keeps the latest copy
        FileCacheDataLoader offline = new FileCacheDataLoader(new IgnoreDataLoader());
        offline.setFileCacheDirectory(dir.toFile());
        offline.setCacheExpirationTime(-1);  // never fetch

        ExpirationAndSignatureCheckStrategy strict = new ExpirationAndSignatureCheckStrategy();
        strict.setAcceptExpiredListOfTrustedLists(acceptExpired);
        strict.setAcceptExpiredTrustedList(acceptExpired);

        TLValidationJob job = new TLValidationJob();
        job.setExecutorService(pool);
        job.setListOfTrustedListSources(lotl);
        job.setOnlineDataLoader(online);
        job.setOfflineDataLoader(offline);
        job.setSynchronizationStrategy(strict);
        job.setTrustedListCertificateSource(into);
        return job;
    }

    /** What the lists vouch for, as of the last refresh. */
    TrustedListsCertificateSource source() { return source; }

    /** Loads the lists again, from the network or from the directory only. Returns how many national lists are in use. */
    synchronized int refresh(boolean online) {
        // Each load starts from nothing and fills its own source, swapped in whole at the end: a validation in
        // flight never sees the lists half-loaded. (A DSS job only hands a source what changed since its last run,
        // so a job cannot be kept and pointed at a new source.)
        TrustedListsCertificateSource fresh = new TrustedListsCertificateSource();
        // Up to four lists at a time: more buys little time and costs memory on a node with many CPUs.
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(4, Math.max(2, Runtime.getRuntime().availableProcessors())));
        try {
            // A fetch only brings the directory up to date. What is then in use is always read back from the
            // directory, so a list that could not be downloaded this time stays in use from its last good copy.
            if (online) {
                TrustedListsCertificateSource fetched = new TrustedListsCertificateSource();
                job(fetched, pool).onlineRefresh();
                List<String> failed = new ArrayList<>();
                for (LOTLInfo lotl : fetched.getSummary().getLOTLInfos()) {
                    if (notDownloaded(lotl)) failed.add("the list of lists");
                    for (TLInfo tl : lotl.getTLInfos()) if (notDownloaded(tl)) failed.add(name(tl));
                }
                notFetched = failed;
            }
            job(fresh, pool).offlineRefresh();
        } finally {
            pool.shutdown();
        }
        source = fresh;
        return valid();
    }

    /** What the last fetch could not download; "the list of lists" first when that one failed. Empty before any fetch. */
    List<String> notFetched() { return notFetched; }

    private static boolean notDownloaded(TLInfo list) {
        return list.getDownloadCacheInfo() == null || list.getDownloadCacheInfo().isError();
    }

    private static String name(TLInfo list) {
        var parsed = list.getParsingCacheInfo();
        return parsed != null && parsed.getTerritory() != null ? parsed.getTerritory() : list.getUrl();
    }

    /** National lists whose signature verified, under a list of lists whose signature verified. */
    int valid() {
        int n = 0;
        for (LOTLInfo lotl : source.getSummary().getLOTLInfos()) {
            if (!ok(lotl)) continue;
            for (TLInfo tl : lotl.getTLInfos()) if (ok(tl)) n++;
        }
        return n;
    }

    /** One line for the log: how many lists are in use, which are left out, and which run out within a week. */
    String status() {
        List<String> out = new ArrayList<>(), soon = new ArrayList<>();
        Instant inAWeek = Instant.now().plus(Duration.ofDays(7));
        int n = 0;
        for (LOTLInfo lotl : source.getSummary().getLOTLInfos()) {
            if (!ok(lotl)) return "0 EU trusted lists in use: the list of lists is missing or its signature does not verify";
            if (expiresBefore(lotl, inAWeek)) soon.add("the list of lists");
            for (TLInfo tl : lotl.getTLInfos()) {
                if (!ok(tl)) { out.add(name(tl)); continue; }
                n++;
                if (expiresBefore(tl, inAWeek)) soon.add(name(tl));
            }
        }
        return n + " EU trusted lists in use"
            + (out.isEmpty() ? "" : "; left out (missing, unreadable, bad signature or expired): " + String.join(", ", out))
            + (soon.isEmpty() ? "" : "; expiring within a week: " + String.join(", ", soon));
    }

    private static boolean expiresBefore(TLInfo list, Instant when) {
        var parsed = list.getParsingCacheInfo();
        return parsed != null && parsed.getNextUpdateDate() != null && parsed.getNextUpdateDate().toInstant().isBefore(when);
    }

    private static boolean ok(TLInfo list) {
        return list.getValidationCacheInfo() != null && list.getValidationCacheInfo().isValid();
    }
}
