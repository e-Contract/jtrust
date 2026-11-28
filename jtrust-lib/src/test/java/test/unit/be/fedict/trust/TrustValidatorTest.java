/*
 * Java Trust Project.
 * Copyright (C) 2009 FedICT.
 * Copyright (C) 2014-2026 e-Contract.be BV.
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
package test.unit.be.fedict.trust;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.KeyPair;
import java.security.Security;
import java.security.SignatureException;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Date;
import java.util.LinkedList;
import java.util.List;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.easymock.EasyMock;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import be.fedict.trust.TrustValidator;
import be.fedict.trust.constraints.CertificateConstraint;
import be.fedict.trust.linker.TrustLinker;
import be.fedict.trust.linker.TrustLinkerResult;
import be.fedict.trust.linker.TrustLinkerResultException;
import be.fedict.trust.linker.TrustLinkerResultReason;
import be.fedict.trust.policy.AlgorithmPolicy;
import be.fedict.trust.policy.DefaultAlgorithmPolicy;
import be.fedict.trust.repository.CertificateRepository;
import be.fedict.trust.test.PKIBuilder;

public class TrustValidatorTest {

	@BeforeAll
	public static void setUp() throws Exception {
		Security.addProvider(new BouncyCastleProvider());
	}

	@Test
	public void createInstance() throws Exception {
		new TrustValidator(null);
	}

	@Test
	public void emptyCertPathFails() throws Exception {
		TrustValidator trustValidator = new TrustValidator(null);
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(new LinkedList<>());
		});
		assertEquals(TrustLinkerResultReason.UNSPECIFIED, result.getReason());
	}

	@Test
	public void emptyNullCertFails() throws Exception {
		// setup
		List<X509Certificate> certificateChain = new LinkedList<>();
		certificateChain.add(null);

		TrustValidator trustValidator = new TrustValidator(null);

		// operate & verify
		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificateChain);
		});
		assertEquals(TrustLinkerResultReason.UNSPECIFIED, result.getReason());
	}

	@Test
	public void doNotTrustUnknownCertificate() throws Exception {
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(certificate)).andReturn(false);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath);
		});
		assertEquals(TrustLinkerResultReason.ROOT, result.getReason());
	}

	@Test
	public void trustKnownCertificate() throws Exception {
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(certificate)).andReturn(true);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);

		EasyMock.replay(mockCertificateRepository);

		trustValidator.isTrusted(certificatePath);

		EasyMock.verify(mockCertificateRepository);
	}

	@Test
	public void trustKnownCertificateSHA256WithRSA() throws Exception {
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").withSignatureAlgorithm("SHA256WithRSA").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(certificate)).andReturn(true);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);

		EasyMock.replay(mockCertificateRepository);

		trustValidator.isTrusted(certificatePath);

		EasyMock.verify(mockCertificateRepository);
	}

	@Test
	public void doNotTrustExpiredCertificate() throws Exception {
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now().plusMonths(2);
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(certificate)).andStubReturn(true);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);

		EasyMock.replay(mockCertificateRepository);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath);
		});
		assertEquals(TrustLinkerResultReason.INVALID_VALIDITY_INTERVAL, result.getReason());
		EasyMock.verify(mockCertificateRepository);
	}

	@Test
	public void historicalTrustExpiredCertificate() throws Exception {
		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now().plusMonths(2);
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(certificate)).andStubReturn(true);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);

		EasyMock.replay(mockCertificateRepository);

		trustValidator.isTrusted(certificatePath,
				Date.from(notBefore.plusWeeks(2).atZone(ZoneId.systemDefault()).toInstant()));
	}

	@Test
	public void notSelfSignedNotTrusted() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);

		EasyMock.replay(mockCertificateRepository);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath);
		});
		assertEquals(TrustLinkerResultReason.NO_TRUST, result.getReason());
		EasyMock.verify(mockCertificateRepository);
	}

	@Test
	public void claimedSelfSignedNotTrusted() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);

		EasyMock.replay(mockCertificateRepository);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath);
		});
		assertEquals(TrustLinkerResultReason.INVALID_SIGNATURE, result.getReason());
		EasyMock.verify(mockCertificateRepository);
	}

	@Test
	public void noTrustLinkerFails() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andStubReturn(true);

		EasyMock.replay(mockCertificateRepository);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath);
		});
		assertEquals(TrustLinkerResultReason.NO_TRUST, result.getReason());
		EasyMock.verify(mockCertificateRepository);
	}

	@Test
	public void testTrustLinkerExplodes() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andThrow(new Exception("boom patat"));
		trustValidator.addTrustLinker(mockTrustLinker);

		EasyMock.replay(mockCertificateRepository, mockTrustLinker);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath, validationDate);
		});
		assertEquals(TrustLinkerResultReason.UNSPECIFIED, result.getReason());

		EasyMock.verify(mockCertificateRepository, mockTrustLinker);
	}

	@Test
	public void trustLink() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andReturn(TrustLinkerResult.TRUSTED);
		trustValidator.addTrustLinker(mockTrustLinker);

		EasyMock.replay(mockCertificateRepository, mockTrustLinker);

		trustValidator.isTrusted(certificatePath, validationDate);

		EasyMock.verify(mockCertificateRepository, mockTrustLinker);
	}

	@Test
	public void trustLinkMD5Certificate() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test")
				.withSignatureAlgorithm("MD5withRSA").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(certificate, rootCertificate, validationDate,
				trustValidator.getRevocationData(), new DefaultAlgorithmPolicy())).andReturn(TrustLinkerResult.TRUSTED);
		trustValidator.addTrustLinker(mockTrustLinker);

		EasyMock.replay(mockCertificateRepository, mockTrustLinker);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath, validationDate);
		});
		assertEquals(TrustLinkerResultReason.INVALID_ALGORITHM, result.getReason());
	}

	@Test
	public void trustMD5CertificateAllowedViaAlgorithmPolicy() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test")
				.withSignatureAlgorithm("MD5withRSA").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andReturn(TrustLinkerResult.TRUSTED);
		trustValidator.addTrustLinker(mockTrustLinker);

		EasyMock.replay(mockCertificateRepository, mockTrustLinker);

		trustValidator.setAlgorithmPolicy(new AlgorithmPolicy() {
			@Override
			public void checkSignatureAlgorithm(String signatureAlgorithm, Date validationDate)
					throws SignatureException {
				// allow all
			}
		});

		trustValidator.isTrusted(certificatePath, validationDate);
	}

	@Test
	public void trustWithCertificateConstraint() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andReturn(TrustLinkerResult.TRUSTED);
		trustValidator.addTrustLinker(mockTrustLinker);

		CertificateConstraint mockCertificateConstraint = EasyMock.createMock(CertificateConstraint.class);
		mockCertificateConstraint.check(certificate);
		trustValidator.addCertificateConstraint(mockCertificateConstraint);

		EasyMock.replay(mockCertificateRepository, mockCertificateConstraint, mockTrustLinker);

		trustValidator.isTrusted(certificatePath, validationDate);

		EasyMock.verify(mockCertificateRepository, mockCertificateConstraint, mockTrustLinker);
	}

	@Test
	public void trustInvalidCertificateConstraint() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andReturn(TrustLinkerResult.TRUSTED);
		trustValidator.addTrustLinker(mockTrustLinker);

		CertificateConstraint mockCertificateConstraint = EasyMock.createMock(CertificateConstraint.class);
		mockCertificateConstraint.check(certificate);
		EasyMock.expectLastCall()
				.andThrow(new TrustLinkerResultException(TrustLinkerResultReason.CONSTRAINT_VIOLATION));
		trustValidator.addCertificateConstraint(mockCertificateConstraint);

		EasyMock.replay(mockCertificateRepository, mockCertificateConstraint, mockTrustLinker);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath, validationDate);
		});
		assertEquals(TrustLinkerResultReason.CONSTRAINT_VIOLATION, result.getReason());
		EasyMock.verify(mockCertificateRepository, mockCertificateConstraint, mockTrustLinker);
	}

	@Test
	public void trustLinkThreeCertificates() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair interKeyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate interCertificate = new PKIBuilder.CertificateBuilder(interKeyPair.getPublic(),
				rootKeyPair.getPrivate(), rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter)
				.withSubjectName("CN=Inter").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), interKeyPair.getPrivate(),
				interCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(interCertificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(interCertificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andReturn(TrustLinkerResult.TRUSTED);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(interCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andReturn(TrustLinkerResult.TRUSTED);
		trustValidator.addTrustLinker(mockTrustLinker);

		EasyMock.replay(mockCertificateRepository, mockTrustLinker);

		trustValidator.isTrusted(certificatePath, validationDate);

		EasyMock.verify(mockCertificateRepository, mockTrustLinker);
	}

	@Test
	public void noTrustLinkFails() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andReturn(TrustLinkerResult.UNDECIDED);
		trustValidator.addTrustLinker(mockTrustLinker);

		EasyMock.replay(mockCertificateRepository, mockTrustLinker);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath, validationDate);
		});
		assertEquals(TrustLinkerResultReason.NO_TRUST, result.getReason());
		EasyMock.verify(mockCertificateRepository, mockTrustLinker);
	}

	@Test
	public void oneTrustLinkerNoFails() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andReturn(TrustLinkerResult.TRUSTED);
		trustValidator.addTrustLinker(mockTrustLinker);

		TrustLinker mockTrustLinker2 = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker2.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andReturn(TrustLinkerResult.UNDECIDED);
		trustValidator.addTrustLinker(mockTrustLinker2);

		EasyMock.replay(mockCertificateRepository, mockTrustLinker, mockTrustLinker2);

		trustValidator.isTrusted(certificatePath, validationDate);
	}

	@Test
	public void unknownTrustLinkFails() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class))).andReturn(TrustLinkerResult.UNDECIDED);
		trustValidator.addTrustLinker(mockTrustLinker);

		EasyMock.replay(mockCertificateRepository, mockTrustLinker);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath, validationDate);
		});
		assertEquals(TrustLinkerResultReason.NO_TRUST, result.getReason());
		EasyMock.verify(mockCertificateRepository, mockTrustLinker);
	}

	@Test
	public void trustLinkerRevocationFails() throws Exception {
		KeyPair rootKeyPair = new PKIBuilder.KeyPairBuilder().build();
		LocalDateTime notBefore = LocalDateTime.now();
		LocalDateTime notAfter = notBefore.plusMonths(1);
		X509Certificate rootCertificate = new PKIBuilder.CertificateBuilder(rootKeyPair).withNotBefore(notBefore)
				.withNotAfter(notAfter).withSubjectName("CN=TestRoot").build();

		KeyPair keyPair = new PKIBuilder.KeyPairBuilder().build();
		X509Certificate certificate = new PKIBuilder.CertificateBuilder(keyPair.getPublic(), rootKeyPair.getPrivate(),
				rootCertificate).withNotBefore(notBefore).withNotAfter(notAfter).withSubjectName("CN=Test").build();

		CertificateRepository mockCertificateRepository = EasyMock.createMock(CertificateRepository.class);
		TrustValidator trustValidator = new TrustValidator(mockCertificateRepository);

		List<X509Certificate> certificatePath = new LinkedList<>();
		certificatePath.add(certificate);
		certificatePath.add(rootCertificate);

		EasyMock.expect(mockCertificateRepository.isTrustPoint(rootCertificate)).andReturn(true);

		Date validationDate = new Date();

		TrustLinker mockTrustLinker = EasyMock.createMock(TrustLinker.class);
		EasyMock.expect(mockTrustLinker.hasTrustLink(EasyMock.eq(certificate), EasyMock.eq(rootCertificate),
				EasyMock.eq(validationDate), EasyMock.eq(trustValidator.getRevocationData()),
				EasyMock.anyObject(AlgorithmPolicy.class)))
				.andThrow(new TrustLinkerResultException(TrustLinkerResultReason.INVALID_REVOCATION_STATUS, "revoked"));
		trustValidator.addTrustLinker(mockTrustLinker);

		EasyMock.replay(mockCertificateRepository, mockTrustLinker);

		TrustLinkerResultException result = Assertions.assertThrows(TrustLinkerResultException.class, () -> {
			trustValidator.isTrusted(certificatePath, validationDate);
		});
		assertEquals(TrustLinkerResultReason.INVALID_REVOCATION_STATUS, result.getReason());
		EasyMock.verify(mockCertificateRepository, mockTrustLinker);
	}
}
