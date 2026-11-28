/*
 * Java Trust Project.
 * Copyright (C) 2009 FedICT.
 * Copyright (C) 2020-2026 e-Contract.be BV.
 *
 * This is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version
 * 3.0 as published by the Free Software Foundation.
 *
 * This software is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this software; if not, see 
 * http://www.gnu.org/licenses/.
 */
package test.unit.be.fedict.trust.constraints;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;

import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import be.fedict.trust.constraints.KeyUsageCertificateConstraint;
import be.fedict.trust.linker.TrustLinkerResultException;
import be.fedict.trust.linker.TrustLinkerResultReason;
import be.fedict.trust.test.PKIBuilder;

public class KeyUsageCertificateConstraintTest {

	private KeyUsageCertificateConstraint testedInstance;

	@BeforeEach
	public void setUp() throws Exception {
		this.testedInstance = new KeyUsageCertificateConstraint();
	}

	@Test
	public void testNoKeyUsage() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").build();

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testFailingOnFalseNonRepudiationFilter() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").build();

		this.testedInstance.setNonRepudiationFilter(false);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testFailingOnTrueNonRepudiationFilter() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").build();

		this.testedInstance.setNonRepudiationFilter(true);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testDigitalSignatureKeyUsage() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withKeyUsage(KeyUsage.digitalSignature).build();

		this.testedInstance.setDigitalSignatureFilter(true);

		// operate
		this.testedInstance.check(certificate);
	}

	@Test
	public void testDigitalSignatureNoNonRepudiationKeyUsage() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withKeyUsage(KeyUsage.digitalSignature).build();

		this.testedInstance.setDigitalSignatureFilter(true);
		this.testedInstance.setNonRepudiationFilter(false);

		// operate
		this.testedInstance.check(certificate);
	}

	@Test
	public void testFailingOnUnexpectedKeyUsageKeyEncipherment() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withKeyUsage(KeyUsage.keyEncipherment).build();

		this.testedInstance.setKeyEnciphermentFilter(false);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testFailingOnUnexpectedKeyUsageDataEncipherment() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withKeyUsage(KeyUsage.dataEncipherment).build();

		this.testedInstance.setDataEnciphermentFilter(false);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testFailingOnUnexpectedKeyUsageKeyAgreement() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withKeyUsage(KeyUsage.keyAgreement).build();

		this.testedInstance.setKeyAgreementFilter(false);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testFailingOnUnexpectedKeyUsageKeyCertSign() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withKeyUsage(KeyUsage.keyCertSign).build();

		this.testedInstance.setKeyCertificateSigningFilter(false);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testFailingOnUnexpectedKeyUsageCrlSign() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withKeyUsage(KeyUsage.cRLSign).build();

		this.testedInstance.setCRLSigningFilter(false);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testFailingOnUnexpectedKeyUsageEncypherOnly() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withKeyUsage(KeyUsage.encipherOnly).build();

		this.testedInstance.setEncipherOnlyFilter(false);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testFailingOnUnexpectedKeyUsageDecypherOnly() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withKeyUsage(KeyUsage.decipherOnly).build();

		this.testedInstance.setDecipherOnlyFilter(false);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testFailingOnMissingKeyUsage() throws Exception {
		// setup
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withKeyUsage(KeyUsage.decipherOnly).build();

		this.testedInstance.setCRLSigningFilter(true);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}
}
