package ai.sigill.gate;

import eu.europa.esig.dss.model.tsl.LOTLInfo;
import eu.europa.esig.dss.model.tsl.TLInfo;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.service.http.commons.CommonsDataLoader;
import eu.europa.esig.dss.service.http.commons.FileCacheDataLoader;
import eu.europa.esig.dss.spi.client.http.IgnoreDataLoader;
import eu.europa.esig.dss.spi.tsl.TrustedListsCertificateSource;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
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

/**
 * The EU trusted lists, loaded and checked by EU DSS: the EU's list of trusted lists, whose signature must verify
 * against the certificates published in the Official Journal, and every national list it points to. A list whose
 * signature does not verify, or that has expired, is left out.
 * <p>
 * The lists live in a directory. {@code refresh(true)} fetches them into it; {@code refresh(false)} only reads what
 * is there, so a site without a network path can be handed a directory filled elsewhere.
 */
final class TrustedLists {
    static final String LOTL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml";
    // Where the certificates that sign the list of lists are announced; later changes of signer chain back to it.
    static final String OFFICIAL_JOURNAL = "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=uriserv:OJ.C_.2019.276.01.0001.01.ENG";

    final TrustedListsCertificateSource source = new TrustedListsCertificateSource();
    private final TLValidationJob job = new TLValidationJob();

    /** @param acceptExpired tests only: keep lists whose next update has passed (a fixture cannot be refreshed) */
    TrustedLists(Path dir, boolean acceptExpired) throws IOException {
        Files.createDirectories(dir);
        CommonTrustedCertificateSource journal = new CommonTrustedCertificateSource();
        try (InputStream in = TrustedLists.class.getResourceAsStream("/eu-lotl-signers.pem")) {
            for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in))
                journal.addCertificate(new CertificateToken((X509Certificate) c));
        } catch (CertificateException e) {
            throw new IOException("the bundled list-of-lists signer certificates are unreadable: " + e.getMessage());
        }
        LOTLSource lotl = new LOTLSource();
        lotl.setUrl(LOTL);
        lotl.setCertificateSource(journal);
        lotl.setSigningCertificatesAnnouncementPredicate(new OfficialJournalSchemeInformationURI(OFFICIAL_JOURNAL));
        lotl.setPivotSupport(true);

        FileCacheDataLoader online = new FileCacheDataLoader(new CommonsDataLoader());
        online.setFileCacheDirectory(dir.toFile());
        online.setCacheExpirationTime(0);    // always fetch; the directory keeps the latest copy
        FileCacheDataLoader offline = new FileCacheDataLoader(new IgnoreDataLoader());
        offline.setFileCacheDirectory(dir.toFile());
        offline.setCacheExpirationTime(-1);  // never fetch

        ExpirationAndSignatureCheckStrategy strict = new ExpirationAndSignatureCheckStrategy();
        strict.setAcceptExpiredListOfTrustedLists(acceptExpired);
        strict.setAcceptExpiredTrustedList(acceptExpired);

        job.setListOfTrustedListSources(lotl);
        job.setOnlineDataLoader(online);
        job.setOfflineDataLoader(offline);
        job.setSynchronizationStrategy(strict);
        job.setTrustedListCertificateSource(source);
    }

    /** Loads the lists again, from the network or from the directory only. Returns how many national lists are in use. */
    synchronized int refresh(boolean online) {
        if (online) job.onlineRefresh(); else job.offlineRefresh();
        return valid();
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

    private static boolean ok(TLInfo list) {
        return list.getValidationCacheInfo() != null && list.getValidationCacheInfo().isValid();
    }
}
