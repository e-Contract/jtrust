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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import be.fedict.trust.constraints.EndEntityCertificateConstraint;
import be.fedict.trust.linker.TrustLinkerResultException;
import be.fedict.trust.linker.TrustLinkerResultReason;
import be.fedict.trust.test.PKIBuilder;

public class EndEntityCertificateConstraintTest {

	private EndEntityCertificateConstraint testedInstance;

	@BeforeEach
	public void setUp() throws Exception {
		this.testedInstance = new EndEntityCertificateConstraint();
	}

	@Test
	public void testEmptyEndEntities() throws Exception {
		// setup
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);

		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withSubjectName("CN=TestRoot")
				.withNotBefore(notBefore).withNotAfter(notAfter).build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withSubjectName("CN=Test").withNotBefore(notBefore).withNotAfter(notAfter).build();

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testEndEntityMisMatch() throws Exception {
		// setup
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);

		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withSubjectName("CN=TestRoot")
				.withNotBefore(notBefore).withNotAfter(notAfter).build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withSubjectName("CN=Test").withNotBefore(notBefore).withNotAfter(notAfter).build();

		KeyPair endKeyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate endCertificate = new PKIBuilder.CertificateBuilder(endKeyPair.getPublic(), keyPair.getPrivate(),
				certificate).withSubjectName("CN=TestEnd").withNotBefore(notBefore).withNotAfter(notAfter).build();

		this.testedInstance.addEndEntity(endCertificate);

		// operate
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			this.testedInstance.check(certificate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
	}

	@Test
	public void testEndEntityMatch() throws Exception {
		// setup
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);

		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withSubjectName("CN=TestRoot")
				.withNotBefore(notBefore).withNotAfter(notAfter).build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withSubjectName("CN=Test").withNotBefore(notBefore).withNotAfter(notAfter).build();

		this.testedInstance.addEndEntity(certificate);

		// operate
		this.testedInstance.check(certificate);
	}
}
