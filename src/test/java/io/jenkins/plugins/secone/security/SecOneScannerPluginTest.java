package io.jenkins.plugins.secone.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Map;

import org.apache.http.StatusLine;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.impl.client.CloseableHttpClient;
import org.jenkinsci.plugins.plaincredentials.StringCredentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import com.cloudbees.plugins.credentials.CredentialsProvider;

import hudson.AbortException;
import hudson.EnvVars;
import hudson.FilePath;
import hudson.Launcher;
import hudson.model.AbstractBuild;
import hudson.model.BuildListener;
import hudson.model.Run;
import hudson.model.TaskListener;
import hudson.util.Secret;
import io.jenkins.plugins.secone.security.object.factory.ObjectFactory;
import io.jenkins.plugins.secone.security.pojo.Threshold;
import jenkins.model.Jenkins;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
public class SecOneScannerPluginTest {

	@Mock
	private AbstractBuild<?, ?> abstractBuild;

	@Mock
	private Run<?, ?> run;

	@Mock
	private FilePath filePath;

	@Mock
	private Launcher launcher;

	@Mock
	private BuildListener buildListener;

	private final TaskListener taskListener = Mockito.mock(TaskListener.class);

	@Mock
	private EnvVars envVars;

	private SecOneScannerPlugin plugin;

	@Mock
	private Jenkins jenkins;

	@Mock
	private org.apache.http.HttpEntity scaHttpEntity;

	@Mock
	private org.apache.http.HttpEntity scaStatusHttpEntity;

	@Mock
	private org.apache.http.HttpEntity sastHttpEntity;

	@Mock
	private org.apache.http.HttpEntity sastStatusHttpEntity;

	@Mock
	private ObjectFactory objectFactory;

	private MockedStatic<Jenkins> mockedJenkins;
	private MockedStatic<CredentialsProvider> mockedCredentialsProvider;

	private static String WORKSPACE_DIRECTORY_LOCATION;

	private static InputStream sampleScaReportStream;

	private static InputStream sampleSastReportStream;

	private static InputStream sampleInitiateSastScanResponseStream;

	private static InputStream sampleInitiateScaScanResponseStream;

	@BeforeEach
	public void setUp() throws Exception {

		WORKSPACE_DIRECTORY_LOCATION = new File("src/test/resources/test-data").getAbsolutePath();

		sampleScaReportStream = new FileInputStream(WORKSPACE_DIRECTORY_LOCATION + "/sampleapp-sca-report.txt");
		sampleSastReportStream = new FileInputStream(WORKSPACE_DIRECTORY_LOCATION + "/sampleapp-sast-report.txt");

		sampleInitiateScaScanResponseStream = new FileInputStream(
				WORKSPACE_DIRECTORY_LOCATION + "/sample-initiate-sca-scan-response.txt");
		sampleInitiateSastScanResponseStream = new FileInputStream(
				WORKSPACE_DIRECTORY_LOCATION + "/sample-initiate-sast-scan-response.txt");
		plugin = new SecOneScannerPlugin("customCredentialsId");
		// Inject mock objectFactory via reflection since it's no longer a constructor param
		java.lang.reflect.Field factoryField = SecOneScannerPlugin.class.getDeclaredField("objectFactory");
		factoryField.setAccessible(true);
		factoryField.set(plugin, objectFactory);
		// These tests queue HTTP responses in call order; the SCA policy call would take one of
		// them. The policy check has its own tests (ScaPolicyEnforcementTest).
		plugin.setSkipPolicy(true);
		when(taskListener.getLogger()).thenReturn(mock(PrintStream.class));
		mockJenkins();
	}

	@AfterEach
	public void close() {
		mockedJenkins.close();
		mockedCredentialsProvider.close();
	}

	@Test
	public void testScanFromUI() throws Exception {
		plugin.setRunSast(false);
		prepareScaScanSetup();
		assertEquals(true, plugin.perform(abstractBuild, launcher, buildListener));
	}

	@Test
	public void testScaScanWithThresholdMediumThreshold() throws Exception {
		plugin.setRunSast(false);
		plugin.setApplyThreshold(true);
		prepareScaScanSetup();
		// fail build if threshold breached
		Threshold threshold = new Threshold("100", "100", "0", "", "fail");

		plugin.setThreshold(threshold);

		assertThrows(AbortException.class, () -> plugin.perform(abstractBuild, launcher, buildListener));

	}

	@Test
	public void testScaScanWithThresholdWhereStatusActionIsFail() throws Exception {
		plugin.setRunSast(false);
		plugin.setApplyThreshold(true);
		prepareScaScanSetup();
		// fail build if threshold breached
		Threshold threshold = new Threshold("0", "10", "", "", "fail");

		plugin.setThreshold(threshold);

		assertThrows(AbortException.class, () -> plugin.perform(abstractBuild, launcher, buildListener));

	}

	@Test
	public void testScaScanWithThresholdWhereStatusActionIsUnstable() throws Exception {
		plugin.setRunSast(false);
		plugin.setApplyThreshold(true);
		prepareScaScanSetup();
		// fail build if threshold breached
		Threshold threshold = new Threshold("0", "10", "", "", "unstable");

		plugin.setThreshold(threshold);

		assertEquals(true, plugin.perform(abstractBuild, launcher, buildListener));
	}

	@Test
	public void testScaScanWithThresholdWhereStatusActionIsContinue() throws Exception {
		plugin.setRunSast(false);
		plugin.setApplyThreshold(true);
		prepareScaScanSetup();
		Threshold threshold = new Threshold("0", "10", "", "", "continue");

		plugin.setThreshold(threshold);

		assertEquals(true, plugin.perform(abstractBuild, launcher, buildListener));

	}

	private void prepareScaScanSetup() throws Exception {

		when(buildListener.getLogger()).thenReturn(System.out);
		when(abstractBuild.getEnvironment(buildListener)).thenReturn(envVars);
		when(envVars.get("SEC1_INSTANCE_URL")).thenReturn("https://api.sec1.io");

		when(envVars.get("WORKSPACE")).thenReturn(WORKSPACE_DIRECTORY_LOCATION);

		StringCredentials apiKeyCred = mock(StringCredentials.class);

		when(CredentialsProvider.findCredentialById(eq("customCredentialsId"), eq(StringCredentials.class),
				eq(abstractBuild), anyList())).thenReturn(apiKeyCred);

		Secret mysecret = mock(Secret.class);

		when(apiKeyCred.getSecret()).thenReturn(mysecret);

		when(apiKeyCred.getSecret().getPlainText()).thenReturn("testApiKey");

		HttpPost httpPost = mock(HttpPost.class);

		when(objectFactory.createHttpPost(anyString())).thenReturn(httpPost);

		CloseableHttpResponse httpResponse = mock(CloseableHttpResponse.class);
		CloseableHttpResponse scaStatusHttpResponse = mock(CloseableHttpResponse.class);

		CloseableHttpClient client = mock(CloseableHttpClient.class);
		when(objectFactory.createHttpClient(any(URI.class))).thenReturn(client);

		when(client.execute(httpPost)).thenReturn(httpResponse).thenReturn(scaStatusHttpResponse);

		StatusLine statusLine = mock(StatusLine.class);
		when(httpResponse.getStatusLine()).thenReturn(statusLine);
		when(statusLine.getStatusCode()).thenReturn(200);
		when(httpResponse.getEntity()).thenReturn(scaHttpEntity);
		when(scaStatusHttpResponse.getEntity()).thenReturn(scaStatusHttpEntity);
		when(scaHttpEntity.getContent()).thenReturn(sampleInitiateScaScanResponseStream);
		when(scaStatusHttpEntity.getContent()).thenReturn(sampleScaReportStream);

		when(objectFactory.getGitFolderConfigPath()).thenReturn("config");

	}

	@Test
	public void testScaSastScanWithThresholdMediumThreshold() throws Exception {
		plugin.setRunSast(true);
		plugin.setApplyThreshold(true);
		prepareScaSastScanSetup();
		// fail build if threshold breached
		Threshold threshold = new Threshold("100", "100", "0", "", "fail");

		plugin.setThreshold(threshold);

		assertThrows(AbortException.class, () -> plugin.perform(abstractBuild, launcher, buildListener));

	}

	@Test
	public void testScaSastScanWithThresholdWhereStatusActionIsFail() throws Exception {
		plugin.setRunSast(true);
		plugin.setApplyThreshold(true);
		prepareScaSastScanSetup();
		// fail build if threshold breached
		Threshold threshold = new Threshold("0", "10", "", "", "fail");

		plugin.setThreshold(threshold);

		assertThrows(AbortException.class, () -> plugin.perform(abstractBuild, launcher, buildListener));

	}

	@Test
	public void testScaSastScanWithThresholdWhereStatusActionIsUnstable() throws Exception {
		plugin.setRunSast(true);
		plugin.setApplyThreshold(true);
		prepareScaSastScanSetup();
		// fail build if threshold breached
		Threshold threshold = new Threshold("0", "10", "", "", "unstable");

		plugin.setThreshold(threshold);

		assertEquals(true, plugin.perform(abstractBuild, launcher, buildListener));
	}

	@Test
	public void testScaSastScanWithThresholdWhereStatusActionIsContinue() throws Exception {
		plugin.setRunSast(true);
		plugin.setApplyThreshold(true);
		prepareScaSastScanSetup();
		// fail build if threshold breached
		Threshold threshold = new Threshold("0", "10", "", "", "continue");

		plugin.setThreshold(threshold);

		assertEquals(true, plugin.perform(abstractBuild, launcher, buildListener));

	}

	private void prepareScaSastScanSetup() throws Exception {

		when(buildListener.getLogger()).thenReturn(System.out);
		when(abstractBuild.getEnvironment(buildListener)).thenReturn(envVars);
		when(envVars.get("SEC1_INSTANCE_URL")).thenReturn("https://api.sec1.io");

		when(envVars.get("WORKSPACE")).thenReturn(WORKSPACE_DIRECTORY_LOCATION);

		StringCredentials apiKeyCred = mock(StringCredentials.class);

		when(CredentialsProvider.findCredentialById(eq("customCredentialsId"), eq(StringCredentials.class),
				eq(abstractBuild), anyList())).thenReturn(apiKeyCred);

		Secret mysecret = mock(Secret.class);

		when(apiKeyCred.getSecret()).thenReturn(mysecret);

		when(apiKeyCred.getSecret().getPlainText()).thenReturn("testApiKey");

		HttpPost httpPost = mock(HttpPost.class);

		when(objectFactory.createHttpPost(anyString())).thenReturn(httpPost);

		CloseableHttpResponse scaHttpResponse = mock(CloseableHttpResponse.class);
		CloseableHttpResponse scaStatusHttpResponse = mock(CloseableHttpResponse.class);
		CloseableHttpResponse sastHttpResponse = mock(CloseableHttpResponse.class);
		CloseableHttpResponse sastStatusHttpResponse = mock(CloseableHttpResponse.class);

		CloseableHttpClient client = mock(CloseableHttpClient.class);
		when(objectFactory.createHttpClient(any(URI.class))).thenReturn(client);

		when(client.execute(any(HttpPost.class))).thenReturn(scaHttpResponse).thenReturn(scaStatusHttpResponse)
				.thenReturn(sastHttpResponse).thenReturn(sastStatusHttpResponse);

		StatusLine statusLine = mock(StatusLine.class);
		when(scaHttpResponse.getStatusLine()).thenReturn(statusLine);
		when(sastHttpResponse.getStatusLine()).thenReturn(statusLine);
		when(sastStatusHttpResponse.getStatusLine()).thenReturn(statusLine);
		when(statusLine.getStatusCode()).thenReturn(200);

		when(scaHttpResponse.getEntity()).thenReturn(scaHttpEntity);
		when(scaStatusHttpResponse.getEntity()).thenReturn(scaStatusHttpEntity);
		when(sastHttpResponse.getEntity()).thenReturn(sastHttpEntity);
		when(sastStatusHttpResponse.getEntity()).thenReturn(sastStatusHttpEntity);
		when(scaHttpEntity.getContent()).thenReturn(sampleInitiateScaScanResponseStream);
		when(scaStatusHttpEntity.getContent()).thenReturn(sampleScaReportStream);
		when(sastHttpEntity.getContent()).thenReturn(sampleInitiateSastScanResponseStream);
		when(sastStatusHttpEntity.getContent()).thenReturn(sampleSastReportStream);
		when(objectFactory.getGitFolderConfigPath()).thenReturn("config");

	}

	private static final byte[] PDF = "%PDF-1.4 sec1 sast report".getBytes(StandardCharsets.ISO_8859_1);

	/** Starts like every .xlsx file: a zip local file header. */
	private static final byte[] XLSX = "PK\u0003\u0004 sec1 workbook".getBytes(StandardCharsets.ISO_8859_1);

	/**
	 * SAST-only build: trigger, one status poll, then (when archiveReport is
	 * set) the report download, which answers with the given status and body.
	 */
	private jenkins.model.ArtifactManager prepareSastReportSetup(File workspace, int reportStatus, byte[] reportBody)
			throws Exception {
		when(buildListener.getLogger()).thenReturn(System.out);
		when(abstractBuild.getEnvironment(buildListener)).thenReturn(envVars);
		when(abstractBuild.getWorkspace()).thenReturn(new FilePath(workspace));
		when(envVars.get("SEC1_INSTANCE_URL")).thenReturn("https://api.sec1.io");
		when(envVars.get("WORKSPACE")).thenReturn(WORKSPACE_DIRECTORY_LOCATION);
		StringCredentials apiKeyCred = mock(StringCredentials.class);
		when(CredentialsProvider.findCredentialById(eq("customCredentialsId"), eq(StringCredentials.class),
				eq(abstractBuild), anyList())).thenReturn(apiKeyCred);
		Secret mysecret = mock(Secret.class);
		when(apiKeyCred.getSecret()).thenReturn(mysecret);
		when(mysecret.getPlainText()).thenReturn("testApiKey");

		when(objectFactory.createHttpPost(anyString())).thenAnswer(inv -> mock(HttpPost.class));
		CloseableHttpClient client = mock(CloseableHttpClient.class);
		when(objectFactory.createHttpClient(any(URI.class))).thenReturn(client);
		CloseableHttpResponse sastHttpResponse = mock(CloseableHttpResponse.class);
		CloseableHttpResponse sastStatusHttpResponse = mock(CloseableHttpResponse.class);
		CloseableHttpResponse reportHttpResponse = mock(CloseableHttpResponse.class);
		when(client.execute(any(HttpPost.class))).thenReturn(sastHttpResponse).thenReturn(sastStatusHttpResponse)
				.thenReturn(reportHttpResponse);
		// The SCA Excel report is a GET.
		when(objectFactory.createHttpGet(anyString())).thenAnswer(inv -> mock(HttpGet.class));
		when(client.execute(any(HttpGet.class))).thenReturn(reportHttpResponse);
		StatusLine ok = mock(StatusLine.class);
		when(ok.getStatusCode()).thenReturn(200);
		when(sastHttpResponse.getStatusLine()).thenReturn(ok);
		when(sastStatusHttpResponse.getStatusLine()).thenReturn(ok);
		when(sastHttpResponse.getEntity()).thenReturn(sastHttpEntity);
		when(sastStatusHttpResponse.getEntity()).thenReturn(sastStatusHttpEntity);
		when(sastHttpEntity.getContent()).thenReturn(sampleInitiateSastScanResponseStream);
		when(sastStatusHttpEntity.getContent()).thenReturn(sampleSastReportStream);
		StatusLine reportLine = mock(StatusLine.class);
		when(reportLine.getStatusCode()).thenReturn(reportStatus);
		when(reportHttpResponse.getStatusLine()).thenReturn(reportLine);
		when(reportHttpResponse.getEntity()).thenReturn(new org.apache.http.entity.ByteArrayEntity(reportBody));
		when(objectFactory.getGitFolderConfigPath()).thenReturn("config");

		jenkins.model.ArtifactManager artifactManager = mock(jenkins.model.ArtifactManager.class);
		when(abstractBuild.pickArtifactManager()).thenReturn(artifactManager);
		return artifactManager;
	}

	@Test
	public void testSastPdfReportIsArchivedWhenRequested() throws Exception {
		File workspace = Files.createTempDirectory("sec1-ws").toFile();
		jenkins.model.ArtifactManager artifactManager = prepareSastReportSetup(workspace, 200, PDF);
		plugin.setRunSca(false);
		plugin.setArchiveReport(true);

		assertTrue(plugin.perform(abstractBuild, launcher, buildListener));

		verify(objectFactory).createHttpPost("https://api.sec1.io/rest/sast/asset/report/status");
		verify(objectFactory).createHttpPost("https://api.sec1.io/rest/sast/report/generate");
		assertEquals(new String(PDF, StandardCharsets.ISO_8859_1), new String(
				Files.readAllBytes(new File(workspace, "sec1-sast-report.pdf").toPath()), StandardCharsets.ISO_8859_1));
		verify(artifactManager).archive(any(FilePath.class), eq(launcher), any(),
				eq(Map.of("sec1-sast-report.pdf", "sec1-sast-report.pdf")));
	}

	@Test
	public void testSastPdfReportIsNotRequestedByDefault() throws Exception {
		File workspace = Files.createTempDirectory("sec1-ws").toFile();
		jenkins.model.ArtifactManager artifactManager = prepareSastReportSetup(workspace, 200, PDF);
		plugin.setRunSca(false);

		assertTrue(plugin.perform(abstractBuild, launcher, buildListener));

		verify(objectFactory, never()).createHttpPost("https://api.sec1.io/rest/sast/report/generate");
		verify(artifactManager, never()).archive(any(), any(), any(), any());
		assertFalse(new File(workspace, "sec1-sast-report.pdf").exists());
	}

	@Test
	public void testSastPdfReportFailureOnlyWarns() throws Exception {
		File workspace = Files.createTempDirectory("sec1-ws").toFile();
		jenkins.model.ArtifactManager artifactManager = prepareSastReportSetup(workspace, 403,
				"{\"error\":\"forbidden\"}".getBytes(StandardCharsets.UTF_8));
		plugin.setRunSca(false);
		plugin.setArchiveReport(true);

		assertTrue(plugin.perform(abstractBuild, launcher, buildListener));

		verify(artifactManager, never()).archive(any(), any(), any(), any());
		assertFalse(new File(workspace, "sec1-sast-report.pdf").exists());
		verify(abstractBuild, never()).setResult(any());
	}

	@Test
	public void testScaPdfReportIsArchivedWhenRequested() throws Exception {
		File workspace = Files.createTempDirectory("sec1-ws").toFile();
		jenkins.model.ArtifactManager artifactManager = prepareSastReportSetup(workspace, 200, PDF);
		// Same three replies, but for SCA: trigger, status, report.
		when(sastHttpEntity.getContent()).thenReturn(sampleInitiateScaScanResponseStream);
		when(sastStatusHttpEntity.getContent()).thenReturn(sampleScaReportStream);
		plugin.setRunSast(false);
		plugin.setArchiveReport(true);

		assertTrue(plugin.perform(abstractBuild, launcher, buildListener));

		verify(objectFactory).createHttpPost(
				"https://api.sec1.io/rest/foss/report/166c316c9df7-efc4-4de4-87d4-5qr454sd/pdf?type=sca-security-assessment");
		assertTrue(new File(workspace, "sec1-sca-report.pdf").exists());
		verify(artifactManager).archive(any(FilePath.class), eq(launcher), any(),
				eq(Map.of("sec1-sca-report.pdf", "sec1-sca-report.pdf")));
	}

	@Test
	public void testSastExcelReportIsArchivedWhenRequested() throws Exception {
		File workspace = Files.createTempDirectory("sec1-ws").toFile();
		jenkins.model.ArtifactManager artifactManager = prepareSastReportSetup(workspace, 200, XLSX);
		HttpPost reportPost = mock(HttpPost.class);
		when(objectFactory.createHttpPost("https://api.sec1.io/rest/sast/report/generate")).thenReturn(reportPost);
		plugin.setRunSca(false);
		plugin.setArchiveReport(true);
		plugin.setReportFormat("excel");

		assertTrue(plugin.perform(abstractBuild, launcher, buildListener));

		verify(reportPost).setEntity(argThat(entity -> {
			try {
				org.json.JSONObject body = new org.json.JSONObject(org.apache.http.util.EntityUtils.toString(entity));
				return "excel".equals(body.optString("format")) && "comprehensive".equals(body.optString("reportType"));
			} catch (java.io.IOException e) {
				return false;
			}
		}));
		assertTrue(new File(workspace, "sec1-sast-report.xlsx").exists());
		assertFalse(new File(workspace, "sec1-sast-report.pdf").exists());
		verify(artifactManager).archive(any(FilePath.class), eq(launcher), any(),
				eq(Map.of("sec1-sast-report.xlsx", "sec1-sast-report.xlsx")));
	}

	@Test
	public void testSastPdfRequestCarriesNoFormat() throws Exception {
		File workspace = Files.createTempDirectory("sec1-ws").toFile();
		prepareSastReportSetup(workspace, 200, PDF);
		HttpPost reportPost = mock(HttpPost.class);
		when(objectFactory.createHttpPost("https://api.sec1.io/rest/sast/report/generate")).thenReturn(reportPost);
		plugin.setRunSca(false);
		plugin.setArchiveReport(true);

		assertTrue(plugin.perform(abstractBuild, launcher, buildListener));

		verify(reportPost).setEntity(argThat(entity -> {
			try {
				return !new org.json.JSONObject(org.apache.http.util.EntityUtils.toString(entity)).has("format");
			} catch (java.io.IOException e) {
				return false;
			}
		}));
		assertTrue(new File(workspace, "sec1-sast-report.pdf").exists());
	}

	@Test
	public void testExcelReportThatIsNotExcelOnlyWarns() throws Exception {
		File workspace = Files.createTempDirectory("sec1-ws").toFile();
		jenkins.model.ArtifactManager artifactManager = prepareSastReportSetup(workspace, 200, PDF);
		plugin.setRunSca(false);
		plugin.setArchiveReport(true);
		plugin.setReportFormat("excel");

		assertTrue(plugin.perform(abstractBuild, launcher, buildListener));

		verify(artifactManager, never()).archive(any(), any(), any(), any());
		assertFalse(new File(workspace, "sec1-sast-report.xlsx").exists());
		verify(abstractBuild, never()).setResult(any());
	}

	@Test
	public void testScaExcelReportIsArchivedWhenRequested() throws Exception {
		File workspace = Files.createTempDirectory("sec1-ws").toFile();
		jenkins.model.ArtifactManager artifactManager = prepareSastReportSetup(workspace, 200, XLSX);
		when(sastHttpEntity.getContent()).thenReturn(sampleInitiateScaScanResponseStream);
		when(sastStatusHttpEntity.getContent()).thenReturn(sampleScaReportStream);
		plugin.setRunSast(false);
		plugin.setArchiveReport(true);
		plugin.setReportFormat("excel");

		assertTrue(plugin.perform(abstractBuild, launcher, buildListener));

		verify(objectFactory).createHttpGet("https://api.sec1.io/rest/foss/report/166c316c9df7-efc4-4de4-87d4-5qr454sd/excel");
		verify(objectFactory, never()).createHttpPost(
				"https://api.sec1.io/rest/foss/report/166c316c9df7-efc4-4de4-87d4-5qr454sd/pdf?type=sca-security-assessment");
		assertTrue(new File(workspace, "sec1-sca-report.xlsx").exists());
		verify(artifactManager).archive(any(FilePath.class), eq(launcher), any(),
				eq(Map.of("sec1-sca-report.xlsx", "sec1-sca-report.xlsx")));
	}

	@Test
	public void testReportFormatValues() {
		assertEquals("pdf", plugin.getReportFormat());
		plugin.setReportFormat("EXCEL");
		assertEquals("excel", plugin.getReportFormat());
		plugin.setReportFormat("xlsx");
		assertEquals("excel", plugin.getReportFormat());
		plugin.setReportFormat(" ");
		assertEquals("pdf", plugin.getReportFormat());
		plugin.setReportFormat(null);
		assertEquals("pdf", plugin.getReportFormat());
		assertThrows(IllegalArgumentException.class, () -> plugin.setReportFormat("docx"));
		assertTrue(SecOneScannerPlugin.isXlsx(XLSX));
		assertFalse(SecOneScannerPlugin.isXlsx(PDF));
		assertTrue(SecOneScannerPlugin.isPdf(PDF));
	}

	@Test
	public void testTriggerFailureNamesStatusAndReason() {
		String url = "https://api.sec1.io/rest/foss/ascan";
		assertEquals("could not reach the Sec1 API at " + url + ". Check SEC1_INSTANCE_URL and the network.",
				SecOneScannerPlugin.triggerFailure(null, url));
		assertEquals("HTTP 403, the Sec1 API key was rejected. Check that the credential holds a current API key."
				+ " Response: 401 Unauthorized",
				SecOneScannerPlugin.triggerFailure(new SecOneScannerPlugin.ScanTriggerResponse(403, "401 Unauthorized\n"), url));
		assertEquals("HTTP 500: {\"error\":\"boom\"}",
				SecOneScannerPlugin.triggerFailure(new SecOneScannerPlugin.ScanTriggerResponse(500, "{\"error\":\"boom\"}"), url));
		assertEquals("HTTP 502.", SecOneScannerPlugin.triggerFailure(new SecOneScannerPlugin.ScanTriggerResponse(502, null), url));
	}

	@Test
	public void testSastCliArgumentsSkipTestFilesByDefault() {
		java.util.List<String> args = SecOneScannerPlugin
				.sastCliArguments("sec1-sast", "/ws/sec1-report.json", "app", "/ws", false, null).toList();
		assertFalse(args.contains("--include-test-and-vendored"));
		assertEquals("/ws", args.get(args.size() - 1));
	}

	@Test
	public void testSastCliArgumentsIncludeTestFilesWhenAsked() {
		java.util.List<String> args = SecOneScannerPlugin
				.sastCliArguments("sec1-sast", "/ws/sec1-report.json", "app", "/ws", true, null).toList();
		assertTrue(args.contains("--include-test-and-vendored"));
		assertEquals("/ws", args.get(args.size() - 1)); // the target stays the last argument
	}

	@Test
	public void testSastCliUploadsToTheConfiguredServer() {
		assertNull(SecOneScannerPlugin.sastCliUploadUrl("https://api.sec1.io"));
		assertNull(SecOneScannerPlugin.sastCliUploadUrl("https://api.sec1.io/"));
		assertNull(SecOneScannerPlugin.sastCliUploadUrl(""));
		assertEquals("https://sec1.example.com/rest/foss/sast/report/file",
				SecOneScannerPlugin.sastCliUploadUrl("https://sec1.example.com/"));

		java.util.List<String> cloud = SecOneScannerPlugin
				.sastCliArguments("sec1-sast", "/ws/sec1-report.json", "app", "/ws", false, null).toList();
		assertFalse(cloud.contains("--upload-url")); // unchanged command line for the Sec1 cloud
		java.util.List<String> own = SecOneScannerPlugin.sastCliArguments("sec1-sast", "/ws/sec1-report.json", "app",
				"/ws", false, "https://sec1.example.com/rest/foss/sast/report/file").toList();
		assertEquals("https://sec1.example.com/rest/foss/sast/report/file",
				own.get(own.indexOf("--upload-url") + 1));
		assertEquals("/ws", own.get(own.size() - 1));
	}

	@Test
	public void testSastStatusReplyReadsErrorBodiesWithoutThrowing() {
		SecOneScannerPlugin.SastStatusReply ready = SecOneScannerPlugin.SastStatusReply.read(200,
				"[{\"reportId\":\"r1\",\"scanStatus\":\"COMPLETED\",\"high\":2}]");
		assertEquals(SecOneScannerPlugin.SastStatusReply.Kind.READY, ready.kind);
		assertEquals(2, ready.status.getInt("high"));

		assertEquals(SecOneScannerPlugin.SastStatusReply.Kind.NOT_FOUND,
				SecOneScannerPlugin.SastStatusReply.read(404, "{\"error\":\"Report not found\"}").kind);
		assertEquals(SecOneScannerPlugin.SastStatusReply.Kind.NOT_FOUND,
				SecOneScannerPlugin.SastStatusReply.read(200, "[]").kind);
		assertEquals(SecOneScannerPlugin.SastStatusReply.Kind.FATAL,
				SecOneScannerPlugin.SastStatusReply.read(401, "401 Unauthorized").kind);
		assertEquals(SecOneScannerPlugin.SastStatusReply.Kind.FATAL,
				SecOneScannerPlugin.SastStatusReply.read(403, "401 Unauthorized").kind);
		assertEquals(SecOneScannerPlugin.SastStatusReply.Kind.RETRY,
				SecOneScannerPlugin.SastStatusReply.read(502, "<html>Bad Gateway</html>").kind);
		assertEquals(SecOneScannerPlugin.SastStatusReply.Kind.RETRY,
				SecOneScannerPlugin.SastStatusReply.read(200, "{\"unexpected\":true}").kind);
		assertEquals(SecOneScannerPlugin.SastStatusReply.Kind.RETRY,
				SecOneScannerPlugin.SastStatusReply.read(200, "[not json").kind);
		assertEquals(SecOneScannerPlugin.SastStatusReply.Kind.RETRY,
				SecOneScannerPlugin.SastStatusReply.read(0, "could not reach the Sec1 API: timeout").kind);
	}

	@Test
	public void testSastStatusPollWaitsForAMissingReportThenGivesUp() throws Exception {
		java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
		java.io.PrintStream log = new java.io.PrintStream(buf, true, "UTF-8");
		SecOneScannerPlugin.SastStatusPoll poll = new SecOneScannerPlugin.SastStatusPoll("r1",
				"https://api.sec1.io/rest/sast/asset/report/status", m -> m);
		SecOneScannerPlugin.SastStatusReply missing = SecOneScannerPlugin.SastStatusReply.read(404,
				"{\"error\":\"Report not found\"}");
		assertNull(poll.accept(missing, 0, log));
		assertNull(poll.accept(missing, 10_000, log));
		assertNull(poll.accept(missing, SecOneScannerPlugin.SAST_STATUS_NOT_FOUND_GRACE_MS, log));
		// the wait is announced once, not every ten seconds
		assertEquals(1, buf.toString("UTF-8").split("is not available yet", -1).length - 1);
		hudson.AbortException e = assertThrows(hudson.AbortException.class,
				() -> poll.accept(missing, SecOneScannerPlugin.SAST_STATUS_NOT_FOUND_GRACE_MS + 1, log));
		assertTrue(e.getMessage().contains("r1 was not found"), e.getMessage());
		assertTrue(e.getMessage().contains("Report not found"), e.getMessage());
		assertTrue(e.getMessage().contains("SEC1_INSTANCE_URL"), e.getMessage());
	}

	@Test
	public void testSastStatusPollRecoversFromAShortOutage() throws Exception {
		java.io.PrintStream log = new java.io.PrintStream(new java.io.ByteArrayOutputStream(), true, "UTF-8");
		SecOneScannerPlugin.SastStatusPoll poll = new SecOneScannerPlugin.SastStatusPoll("r1", "u", m -> m);
		SecOneScannerPlugin.SastStatusReply gateway = SecOneScannerPlugin.SastStatusReply.read(502, "<html/>");
		for (int i = 1; i < SecOneScannerPlugin.SAST_STATUS_MAX_CONSECUTIVE_ERRORS; i++) {
			assertNull(poll.accept(gateway, i, log));
		}
		org.json.JSONObject row = poll.accept(SecOneScannerPlugin.SastStatusReply.read(200,
				"[{\"scanStatus\":\"SCANNING\"}]"), 100, log);
		assertEquals("SCANNING", row.getString("scanStatus"));
		// the count starts again after a good reply
		for (int i = 1; i < SecOneScannerPlugin.SAST_STATUS_MAX_CONSECUTIVE_ERRORS; i++) {
			assertNull(poll.accept(gateway, 100 + i, log));
		}
		hudson.AbortException e = assertThrows(hudson.AbortException.class, () -> poll.accept(gateway, 200, log));
		assertTrue(e.getMessage().contains("HTTP 502"), e.getMessage());
	}

	@Test
	public void testSastStatusPollFailsAtOnceWhenTheKeyIsRefused() throws Exception {
		java.io.PrintStream log = new java.io.PrintStream(new java.io.ByteArrayOutputStream(), true, "UTF-8");
		SecOneScannerPlugin.SastStatusPoll poll = new SecOneScannerPlugin.SastStatusPoll("r1", "u", m -> m);
		hudson.AbortException e = assertThrows(hudson.AbortException.class,
				() -> poll.accept(SecOneScannerPlugin.SastStatusReply.read(403, "401 Unauthorized"), 0, log));
		assertTrue(e.getMessage().contains("API key was rejected"), e.getMessage());
	}

	@Test
	public void testSastApiRequestCarriesIncludeTestFilesOnlyWhenOn() {
		SecOneScannerPlugin plugin = new SecOneScannerPlugin("credentialsId");
		org.json.JSONObject off = plugin.buildSastScanRequest(new StringBuilder("https://github.com/o/r.git"), "main",
				new StringBuilder("app"), "1.0").getJSONArray("scanRequestList").getJSONObject(0);
		assertFalse(off.has("includeTestFiles")); // unchanged request when the option is off
		assertEquals("jenkins", off.getString("source"));
		plugin.setSastIncludeTestFiles(true);
		org.json.JSONObject on = plugin.buildSastScanRequest(new StringBuilder("https://github.com/o/r.git"), "main",
				new StringBuilder("app"), "1.0").getJSONArray("scanRequestList").getJSONObject(0);
		assertTrue(on.getBoolean("includeTestFiles"));
	}

	@Test
	public void testSastIncludeTestFilesDefaultsOff() {
		SecOneScannerPlugin plugin = new SecOneScannerPlugin("credentialsId");
		assertFalse(plugin.isSastIncludeTestFiles());
		plugin.setSastIncludeTestFiles(true);
		assertTrue(plugin.isSastIncludeTestFiles());
	}

	@Test
	public void testReportIdFromUrl() {
		assertEquals("65568086-f399-4bfd-90da-f75010857713", SecOneScannerPlugin.reportIdFromUrl(
				"https://unified.sec1.io/dashboard-scan-details/65568086-f399-4bfd-90da-f75010857713"));
		assertEquals("65568086-f399-4bfd-90da-f75010857713", SecOneScannerPlugin.reportIdFromUrl(
				"https://unified.sec1.io/dashboard-scan-details/65568086-f399-4bfd-90da-f75010857713/"));
		assertNull(SecOneScannerPlugin.reportIdFromUrl(""));
		assertNull(SecOneScannerPlugin.reportIdFromUrl(null));
		assertNull(SecOneScannerPlugin.reportIdFromUrl("https://unified.sec1.io/dashboard"));
	}

	@Test
	public void testInvalidScmUrl() throws Exception {
		when(buildListener.getLogger()).thenReturn(System.out);
		when(abstractBuild.getEnvironment(buildListener)).thenReturn(envVars);
		when(envVars.get("SEC1_INSTANCE_URL")).thenReturn("https://api.sec1.io");

		StringCredentials apiKeyCred = mock(StringCredentials.class);

		when(CredentialsProvider.findCredentialById(eq("customCredentialsId"), eq(StringCredentials.class),
				eq(abstractBuild), anyList())).thenReturn(apiKeyCred);

		Secret mysecret = mock(Secret.class);

		when(apiKeyCred.getSecret()).thenReturn(mysecret);

		when(apiKeyCred.getSecret().getPlainText()).thenReturn("testApiKey");

		assertThrows(AbortException.class, () -> plugin.perform(abstractBuild, launcher, buildListener));
	}

	@Test
	public void testScanFromUIException() throws Exception {
		when(buildListener.getLogger()).thenReturn(System.out);
		when(abstractBuild.getEnvironment(buildListener)).thenReturn(envVars);

		when(envVars.get("WORKSPACE")).thenReturn(WORKSPACE_DIRECTORY_LOCATION);

		assertThrows(AbortException.class, () -> plugin.perform(abstractBuild, launcher, buildListener));
	}

	/** Every Sec1 address a pipeline run with this step environment calls. */
	private java.util.List<String> addressesCalledFromPipeline(EnvVars stepEnv) throws Exception {
		plugin.setRunSast(false);
		prepareScaScanSetup(); // the run's own environment says https://api.sec1.io
		stepEnv.put("WORKSPACE", WORKSPACE_DIRECTORY_LOCATION);
		plugin.perform(abstractBuild, new FilePath(new File(WORKSPACE_DIRECTORY_LOCATION)), stepEnv, launcher, buildListener);
		org.mockito.ArgumentCaptor<String> url = org.mockito.ArgumentCaptor.forClass(String.class);
		verify(objectFactory, Mockito.atLeastOnce()).createHttpPost(url.capture());
		return url.getAllValues();
	}

	@Test
	public void testPipelineInstanceUrlIsUsed() throws Exception {
		EnvVars stepEnv = new EnvVars();
		stepEnv.put("SEC1_INSTANCE_URL", "https://sec1.customer.example");
		for (String url : addressesCalledFromPipeline(stepEnv)) {
			assertTrue(url.startsWith("https://sec1.customer.example/"), url);
		}
	}

	@Test
	public void testPipelineWithoutInstanceUrlUsesTheDefault() throws Exception {
		for (String url : addressesCalledFromPipeline(new EnvVars())) {
			assertTrue(url.startsWith("https://api.sec1.io/"), url);
		}
	}

	@Test
	public void testPerformFromScriptException() throws Exception {
		assertThrows(AbortException.class, () -> plugin.perform(run, filePath, envVars, launcher, taskListener));
	}

	@Test
	public void testGetApiKey() throws Exception {

		String apiKey = "testApiKey";

		when(CredentialsProvider.findCredentialById(anyString(), eq(StringCredentials.class), any(Run.class),
				anyList())).thenReturn(null);

		mockApiKeyJourney("SEC1_API_KEY");

		assertEquals(apiKey, plugin.getApiKey(run, taskListener));
	}

	private void mockApiKeyJourney(String keyID) {

		StringCredentials apiKeyCred = mock(StringCredentials.class);

		when(CredentialsProvider.findCredentialById(eq(keyID), eq(StringCredentials.class), any(Run.class), anyList()))
				.thenReturn(apiKeyCred);

		Secret mysecret = mock(Secret.class);

		when(apiKeyCred.getSecret()).thenReturn(mysecret);

		when(apiKeyCred.getSecret().getPlainText()).thenReturn("testApiKey");
	}

	@Test
	public void testGetApiKeyWithCustomCredentialsId() throws Exception {
		String apiKey = "testApiKey";
		plugin.setApiCredentialsId("customCredentialsId");

		mockApiKeyJourney("customCredentialsId");

		assertEquals(apiKey, plugin.getApiKey(run, taskListener));

	}

	@Test
	public void testGetApiKeyWithNoCredentials() throws Exception {
		when(CredentialsProvider.findCredentialById(anyString(), eq(StringCredentials.class), eq(run), anyList()))
				.thenReturn(null);
		assertNull(plugin.getApiKey(run, taskListener));
	}

	private void mockJenkins() {
		mockedJenkins = mockStatic(Jenkins.class);
		when(Jenkins.get()).thenReturn(jenkins);
		mockedCredentialsProvider = mockStatic(CredentialsProvider.class);
	}

	@Test
	public void testParseHeadBranchKeepsSlashesAndIgnoresDetachedHead() {
		assertEquals("feature/scm-url-config", plugin.parseHeadBranch("ref: refs/heads/feature/scm-url-config\n"));
		assertEquals("main", plugin.parseHeadBranch("ref: refs/heads/main"));
		assertNull(plugin.parseHeadBranch("73c8cb6fa1b2c3d4e5f60718293a4b5c6d7e8f90"));
		assertNull(plugin.parseHeadBranch(null));
	}

	@Test
	public void testParseRemoteOriginUrlStripsCredentialsAndStopsAtNextSection() {
		String config = "[core]\n\tbare = false\n"
				+ "[remote \"origin\"]\n\turl = https://user:secret@github.com/org/repo.git\n"
				+ "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
				+ "[remote \"upstream\"]\n\turl = https://github.com/other/repo.git\n";
		String url = plugin.parseRemoteOriginUrl(config);
		assertNotNull(url);
		assertFalse(url.contains("secret"));
		assertTrue(url.contains("github.com/org/repo"));
		assertNull(plugin.parseRemoteOriginUrl("[core]\n\tbare = false\n"));
	}

	@Test
	public void testTeamIdComesFromTheStepThenTheEnvironment() throws Exception {
		assertNull(SecOneScannerPlugin.resolveTeamId(null, null));
		assertNull(SecOneScannerPlugin.resolveTeamId(" ", ""));
		assertEquals("team-a", SecOneScannerPlugin.resolveTeamId(" team-a ", "team-b"));
		assertEquals("9aa25a98-1f0e-4c1b-9d3e-000000000001",
				SecOneScannerPlugin.resolveTeamId(null, "9aa25a98-1f0e-4c1b-9d3e-000000000001"));
	}

	@Test
	public void testTeamIdThatIsNotAnIdIsRefused() {
		assertThrows(AbortException.class, () -> SecOneScannerPlugin.resolveTeamId("Payments Team", null));
		assertThrows(AbortException.class, () -> SecOneScannerPlugin.resolveTeamId("a\r\nx-evil: 1", null));
		assertThrows(AbortException.class, () -> SecOneScannerPlugin.resolveTeamId(null, "-leading-hyphen"));
		assertThrows(AbortException.class, () -> SecOneScannerPlugin.resolveTeamId("a".repeat(101), null));
		assertTrue(SecOneScannerPlugin.isTeamId("a".repeat(100)));
		assertTrue(SecOneScannerPlugin.isTeamId("team_1.eu-west"));
	}

	@Test
	public void testTeamRefusalIsTheServersMessageOnA403() {
		String body = "{\"error\": \"Team t-9 (sec1-team-id) is not your team or one of its sub-teams, so the scan cannot be filed under it.\"}";
		assertEquals("Team t-9 (sec1-team-id) is not your team or one of its sub-teams, so the scan cannot be filed under it.",
				SecOneScannerPlugin.teamRefusal("t-9", 403, body));
		// No team was sent, another status, or a body without the message: not a team refusal.
		assertNull(SecOneScannerPlugin.teamRefusal(null, 403, body));
		assertNull(SecOneScannerPlugin.teamRefusal("t-9", 401, body));
		assertNull(SecOneScannerPlugin.teamRefusal("t-9", 403, "Forbidden"));
		assertNull(SecOneScannerPlugin.teamRefusal("t-9", 403, "{}"));
	}

	@Test
	public void testScanSendsTheTeamIdHeaderWhenSet() throws Exception {
		plugin.setRunSast(false);
		plugin.setTeamId(" team-a ");
		prepareScaScanSetup();
		assertEquals(true, plugin.perform(abstractBuild, launcher, buildListener));
		verify(objectFactory.createHttpPost("any")).setHeader(SecOneScannerPlugin.TEAM_ID_HEADER, "team-a");
	}

	@Test
	public void testScanSendsNoTeamIdHeaderWhenNotSet() throws Exception {
		plugin.setRunSast(false);
		prepareScaScanSetup();
		assertEquals(true, plugin.perform(abstractBuild, launcher, buildListener));
		verify(objectFactory.createHttpPost("any"), never()).setHeader(eq(SecOneScannerPlugin.TEAM_ID_HEADER), anyString());
	}

	@Test
	public void testScanUsesTeamIdFromTheEnvironmentWhenTheStepHasNone() throws Exception {
		plugin.setRunSast(false);
		prepareScaScanSetup();
		when(envVars.get(SecOneScannerPlugin.TEAM_ID_ENV)).thenReturn("team-env");
		assertEquals(true, plugin.perform(abstractBuild, launcher, buildListener));
		verify(objectFactory.createHttpPost("any")).setHeader(SecOneScannerPlugin.TEAM_ID_HEADER, "team-env");
	}

	@Test
	public void testScanWithAnInvalidTeamIdFailsBeforeAnyRequest() throws Exception {
		plugin.setRunSast(false);
		plugin.setTeamId("not an id");
		prepareScaScanSetup();
		assertThrows(AbortException.class, () -> plugin.perform(abstractBuild, launcher, buildListener));
		verify(objectFactory, never()).createHttpClient(any(URI.class));
	}

	@Test
	public void testAppNameDefaultsToRepositoryAtCheckoutRoot() {
		assertEquals("acme/shop", SecOneScannerPlugin.resolveAppName(null, "acme/shop", null));
		assertEquals("acme/shop.git", SecOneScannerPlugin.resolveAppName(" ", "acme/shop.git", ""));
	}

	@Test
	public void testAppNameIsDistinctPerScannedSubDirectory() {
		String payments = SecOneScannerPlugin.resolveAppName(null, "acme/shop", "services/payments");
		String orders = SecOneScannerPlugin.resolveAppName(null, "acme/shop.git", "services/orders");

		assertEquals("acme/shop/services/payments", payments);
		assertEquals("acme/shop/services/orders", orders);
	}

	@Test
	public void testConfiguredAppNameWins() {
		assertEquals("payments-service",
				SecOneScannerPlugin.resolveAppName(" payments-service ", "acme/shop", "services/payments"));
	}

	@Test
	public void testRelativeSubPath() {
		assertEquals("services/payments", SecOneScannerPlugin.relativeSubPath("/ws/job", "/ws/job/services/payments/"));
		assertEquals("services/payments",
				SecOneScannerPlugin.relativeSubPath("C:\\ws\\job", "C:\\ws\\job\\services\\payments"));
		assertNull(SecOneScannerPlugin.relativeSubPath("/ws/job", "/ws/job"));
		assertNull(SecOneScannerPlugin.relativeSubPath("/ws/job", "/ws/job-2/services"));
		assertNull(SecOneScannerPlugin.relativeSubPath(null, "/ws/job"));
	}

	@Test
	public void testScanSubPathIsRelativeToTheCheckoutRoot() throws Exception {
		File jobRoot = Files.createTempDirectory("sec1-job").toFile();
		File checkout = new File(jobRoot, "src");
		File service = new File(checkout, "services/payments");
		assertTrue(service.mkdirs());
		assertTrue(new File(checkout, ".git").mkdir());

		// A service directory below the checkout, and the checkout itself (also when it is not the job root).
		assertEquals("services/payments",
				SecOneScannerPlugin.resolveScanSubPath(new FilePath(service), jobRoot.getAbsolutePath()));
		assertNull(SecOneScannerPlugin.resolveScanSubPath(new FilePath(checkout), jobRoot.getAbsolutePath()));
		// No checkout above the step's directory: the name stays the repository's.
		File plain = Files.createTempDirectory("sec1-plain").toFile();
		assertNull(SecOneScannerPlugin.resolveScanSubPath(new FilePath(plain), plain.getAbsolutePath()));
	}

	@Test
	public void testConfiguredAppNameIsSentWithTheScanRequest() throws Exception {
		File workspace = Files.createTempDirectory("sec1-ws").toFile();
		prepareSastReportSetup(workspace, 200, PDF);
		java.util.List<HttpPost> posts = new java.util.ArrayList<>();
		when(objectFactory.createHttpPost(anyString())).thenAnswer(inv -> {
			HttpPost post = mock(HttpPost.class);
			posts.add(post);
			return post;
		});
		plugin.setRunSca(false);
		plugin.setScmUrl("https://github.com/acme/shop");
		plugin.setAppName("payments-service");

		assertTrue(plugin.perform(abstractBuild, launcher, buildListener));

		org.mockito.ArgumentCaptor<org.apache.http.HttpEntity> body = org.mockito.ArgumentCaptor
				.forClass(org.apache.http.HttpEntity.class);
		verify(posts.get(0)).setEntity(body.capture());
		String request = org.apache.http.util.EntityUtils.toString(body.getValue(), StandardCharsets.UTF_8);
		assertTrue(request.contains("\"appName\":\"payments-service\""), request);
	}
}
