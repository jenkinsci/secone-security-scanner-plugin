package io.jenkins.plugins.secone.security;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;

import org.apache.commons.io.output.TeeOutputStream;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.math.NumberUtils;
import org.apache.http.ConnectionClosedException;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.client.methods.HttpRequestBase;
import org.apache.http.entity.ByteArrayEntity;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.util.EntityUtils;
import org.jenkinsci.Symbol;
import org.jenkinsci.plugins.plaincredentials.StringCredentials;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.kohsuke.stapler.AncestorInPath;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.verb.POST;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.cloudbees.plugins.credentials.CredentialsProvider;

import hudson.AbortException;
import hudson.CopyOnWrite;
import hudson.EnvVars;
import hudson.Extension;
import hudson.FilePath;
import hudson.Launcher;
import hudson.Plugin;
import hudson.XmlFile;
import hudson.model.AbstractBuild;
import hudson.model.AbstractProject;
import hudson.model.BuildListener;
import hudson.model.Job;
import hudson.model.Node;
import hudson.model.Result;
import hudson.model.Run;
import hudson.model.TaskListener;
import hudson.tasks.BuildStepDescriptor;
import hudson.tasks.Builder;
import hudson.util.ArgumentListBuilder;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import io.jenkins.plugins.secone.security.object.factory.ObjectFactory;
import io.jenkins.plugins.secone.security.pojo.Threshold;
import io.jenkins.plugins.secone.security.tools.Sec1CliInstallation;
import io.jenkins.plugins.secone.security.tools.Sec1SastInstallation;
import hudson.model.Item;
import jenkins.model.Jenkins;
import jenkins.tasks.SimpleBuildStep;

public class SecOneScannerPlugin extends Builder implements SimpleBuildStep {

	private static final Logger logger = LoggerFactory.getLogger(SecOneScannerPlugin.class);

	private static final String API_CONTEXT = "/rest";

	private static final String SCA_SCAN_API = "/foss/ascan?enableSbom=true";

	private static final String SCA_STATUS_CHECK_URL = "/foss/report/status";

	private static final String INSTANCE_URL = "SEC1_INSTANCE_URL";

	private static final String DASHBOARD_URL = "SEC1_DASHBOARD_URL";

	private static final String SAST_SCAN_API = "/foss/sast/ascan";

	private static final String SAST_STATUS_CHECK_URL = "/sast/asset/report/status";
	private static final String SAST_REPORT_UPLOAD_URL = "/foss/sast/report/file";
	private static final String DEFAULT_INSTANCE_URL = "https://api.sec1.io";

	private static final String SAST_REPORT_API = "/sast/report/generate";

	static final String SAST_REPORT_FILE = "sec1-sast-report.pdf";

	static final String SCA_REPORT_FILE = "sec1-sca-report.pdf";

	static final String SAST_REPORT_EXCEL_FILE = "sec1-sast-report.xlsx";

	static final String SCA_REPORT_EXCEL_FILE = "sec1-sca-report.xlsx";

	/** Values of reportFormat. */
	static final String REPORT_FORMAT_PDF = "pdf";

	static final String REPORT_FORMAT_EXCEL = "excel";

	private static final String EXCEL_MIME_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

	private static final java.util.regex.Pattern REPORT_URL_ID =
			java.util.regex.Pattern.compile("([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/?$");

	private static final String API_KEY = "SEC1_API_KEY";

	private static final String API_KEY_HEADER = "sec1-api-key";
	private static final String SCA_POLICY_EVALUATE_URL = "/foss/sca/policy/evaluate";

	static final String TEAM_ID_ENV = "SEC1_TEAM_ID";

	static final String TEAM_ID_HEADER = "sec1-team-id";

	private static final java.util.regex.Pattern TEAM_ID_PATTERN =
			java.util.regex.Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,99}");

	private String apiCredentialsId;
	private boolean applyThreshold;

	private String actionOnThresholdBreached;

	private Threshold threshold;

	private boolean runSca;

	private boolean runSast;

	private String scanTag;

	private String scmUrl;

	/** Application name the scan is reported under; blank derives it from the repository. */
	private String appName;

	/** Team the scan is filed under; blank files it under the API key owner's team. */
	private String teamId;

	private String scanMode;

	private String scaMode;

	private String sbomFile;

	private String scaInstallation;

	private String cliInstallation;

	private boolean asyncScan;

	private boolean sastIncrementalScan;

	/** SAST: scan test, generated and vendored files too (skipped by default). */
	private boolean sastIncludeTestFiles;

	private String sastMode;

	private String sastInstallation;

	private boolean archiveReport;

	/** Format of the archived reports: pdf (default, also when unset) or excel. */
	private String reportFormat;

	/** Skip the server-side SCA policy check after the scan. */
	private boolean skipPolicy;

	private boolean printInAnsiColor;

	private transient FilePath workspaceForCli;
	private transient Launcher launcherForCli;
	private transient EnvVars envForCli;
	private transient Run<?, ?> runForReport;
	private transient String teamIdForScan;

	private ObjectFactory objectFactory;

	@DataBoundConstructor
	public SecOneScannerPlugin(String apiCredentialsId) {
		this.apiCredentialsId = apiCredentialsId;
		this.objectFactory = new ObjectFactory();
		this.runSca = true;
		this.runSast = true;
	}

	public String getApiCredentialsId() {
		return apiCredentialsId;
	}

	public void setApiCredentialsId(String apiCredentialsId) {
		this.apiCredentialsId = apiCredentialsId;
	}

	public boolean isApplyThreshold() {
		return applyThreshold;
	}

	@DataBoundSetter
	public void setApplyThreshold(boolean applyThreshold) {
		this.applyThreshold = applyThreshold;
	}

	public Threshold getThreshold() {
		return threshold;
	}

	@DataBoundSetter
	public void setThreshold(Threshold threshold) {
		this.threshold = threshold;
	}

	public String getActionOnThresholdBreached() {
		return actionOnThresholdBreached;
	}

	@DataBoundSetter
	public void setActionOnThresholdBreached(String actionOnThresholdBreached) {
		this.actionOnThresholdBreached = actionOnThresholdBreached;
	}

	public boolean isRunSca() {
		return runSca;
	}

	@DataBoundSetter
	public void setRunSca(boolean runSca) {
		this.runSca = runSca;
	}

	public boolean isRunSast() {
		return runSast;
	}

	@DataBoundSetter
	public void setRunSast(boolean runSast) {
		this.runSast = runSast;
	}

	public String getScanTag() {
		return scanTag;
	}

	@DataBoundSetter
	public void setScanTag(String scanTag) {
		this.scanTag = scanTag;
	}

	public String getScmUrl() {
		return scmUrl;
	}

	@DataBoundSetter
	public void setScmUrl(String scmUrl) {
		this.scmUrl = scmUrl;
	}

	public String getAppName() {
		return appName;
	}

	@DataBoundSetter
	public void setAppName(String appName) {
		this.appName = appName;
	}

	public String getTeamId() {
		return teamId;
	}

	@DataBoundSetter
	public void setTeamId(String teamId) {
		this.teamId = StringUtils.trimToNull(teamId);
	}

	public String getScanMode() {
		return StringUtils.isBlank(scanMode) ? "api" : scanMode;
	}

	@DataBoundSetter
	public void setScanMode(String scanMode) {
		this.scanMode = scanMode;
	}

	/* Deprecated: per-scan mode. Use scanMode, which drives both scans. */
	public String getScaMode() {
		return StringUtils.isBlank(scaMode) ? "api" : scaMode;
	}

	@Deprecated
	@DataBoundSetter
	public void setScaMode(String scaMode) {
		this.scaMode = scaMode;
	}

	public String getSbomFile() {
		return sbomFile;
	}

	@DataBoundSetter
	public void setSbomFile(String sbomFile) {
		this.sbomFile = sbomFile;
	}

	public String getCliInstallation() {
		return cliInstallation;
	}

	@DataBoundSetter
	public void setCliInstallation(String cliInstallation) {
		this.cliInstallation = cliInstallation;
	}

	/* Deprecated: use cliInstallation, which serves both SCA and SAST. */
	public String getScaInstallation() {
		return scaInstallation;
	}

	@Deprecated
	@DataBoundSetter
	public void setScaInstallation(String scaInstallation) {
		this.scaInstallation = scaInstallation;
	}

	public boolean isAsyncScan() {
		return asyncScan;
	}

	@DataBoundSetter
	public void setAsyncScan(boolean asyncScan) {
		this.asyncScan = asyncScan;
	}

	public boolean isArchiveReport() {
		return archiveReport;
	}

	@DataBoundSetter
	public void setArchiveReport(boolean archiveReport) {
		this.archiveReport = archiveReport;
	}

	public String getReportFormat() {
		return reportFormat == null ? REPORT_FORMAT_PDF : reportFormat;
	}

	/**
	 * pdf (default) or excel; xlsx is accepted for excel, case is ignored and a
	 * blank value means pdf. Any other value is a configuration error.
	 */
	@DataBoundSetter
	public void setReportFormat(String reportFormat) {
		this.reportFormat = normalizeReportFormat(reportFormat);
	}

	static String normalizeReportFormat(String reportFormat) {
		String value = StringUtils.trimToEmpty(reportFormat).toLowerCase(java.util.Locale.ROOT);
		if (value.isEmpty() || value.equals(REPORT_FORMAT_PDF)) {
			return REPORT_FORMAT_PDF;
		}
		if (value.equals(REPORT_FORMAT_EXCEL) || value.equals("xlsx")) {
			return REPORT_FORMAT_EXCEL;
		}
		throw new IllegalArgumentException("reportFormat must be 'pdf' or 'excel', not '" + reportFormat + "'");
	}

	private boolean isExcelReport() {
		return REPORT_FORMAT_EXCEL.equals(getReportFormat());
	}

	public boolean isSkipPolicy() {
		return skipPolicy;
	}

	@DataBoundSetter
	public void setSkipPolicy(boolean skipPolicy) {
		this.skipPolicy = skipPolicy;
	}

	public boolean isSastIncrementalScan() {
		return sastIncrementalScan;
	}

	public boolean isSastIncludeTestFiles() {
		return sastIncludeTestFiles;
	}

	@DataBoundSetter
	public void setSastIncludeTestFiles(boolean sastIncludeTestFiles) {
		this.sastIncludeTestFiles = sastIncludeTestFiles;
	}

	@DataBoundSetter
	public void setSastIncrementalScan(boolean sastIncrementalScan) {
		this.sastIncrementalScan = sastIncrementalScan;
	}

	public String getSastMode() {
		return StringUtils.isBlank(sastMode) ? "api" : sastMode;
	}

	@DataBoundSetter
	public void setSastMode(String sastMode) {
		this.sastMode = sastMode;
	}

	public String getSastInstallation() {
		return sastInstallation;
	}

	@DataBoundSetter
	public void setSastInstallation(String sastInstallation) {
		this.sastInstallation = sastInstallation;
	}

	private boolean isCliScanMode() {
		return "cli".equalsIgnoreCase(getScanMode());
	}

	private boolean isSastCliMode() {
		// scanMode: 'cli' switches both scans; legacy sastMode kept for
		// configurations written before the single flag existed.
		return isCliScanMode() || "cli".equalsIgnoreCase(getSastMode());
	}

	private boolean isScaSbomMode() {
		return isCliScanMode() || "sbom".equalsIgnoreCase(getScaMode());
	}

	private boolean isAsyncFireAndForget() {
		return asyncScan && !applyThreshold;
	}

	// Backward compatibility for tag
	public String getTag() {
		return scanTag;
	}

	public void setTag(String tag) {
		this.scanTag = tag;
	}

	// Backward compatibility
	public boolean isRunSec1SastSecurity() {
		return runSast;
	}

	public void setRunSec1SastSecurity(boolean runSec1SastSecurity) {
		this.runSast = runSec1SastSecurity;
	}

	// from UI
	@Override
	public boolean perform(AbstractBuild<?, ?> build, Launcher launcher, BuildListener listener)
			throws IOException, InterruptedException {
		// printStartMessage(listener);
		if (threshold != null) {
			applyThreshold = true;
		}
		if (objectFactory == null) {
			objectFactory = new ObjectFactory();
		}
		printInAnsiColor = isAnsiColorPluginInstalled(build.getParent());
		this.workspaceForCli = build.getWorkspace();
		this.launcherForCli = launcher;
		this.envForCli = build.getEnvironment(listener);
		String workingDirectory = getGitWorkingDirectory(build.getEnvironment(listener), listener);
		int result = performScan(build, listener, applyThreshold, workingDirectory);
		if (result != 0) {
			build.setResult(Result.UNSTABLE);
		}
		return true;
	}

	private void printScaStartMessage(TaskListener listener) {
		printLogs(listener.getLogger(), "=============== Sec1 SCA Scan Start ===============", "g");
	}

	private void printScaEndMessage(TaskListener listener) {
		printLogs(listener.getLogger(), "=============== Sec1 SCA Scan End ===============", "g");
	}

	private void printSastStartMessage(TaskListener listener) {
		printLogs(listener.getLogger(), "=============== Sec1 SAST Scan Start ===============", "g");
	}

	private void printSastEndMessage(TaskListener listener) {
		printLogs(listener.getLogger(), "=============== Sec1 SAST Scan End ===============", "g");
	}

	private String getInstanceUrl(EnvVars envVars, TaskListener listener) {
		String instanceUrl = envVars.get(INSTANCE_URL);
		if (StringUtils.isNotBlank(instanceUrl)) {
			listener.getLogger().println("SEC1_INSTANCE_URL : " + instanceUrl);
			return instanceUrl;
		}
		// listener.getLogger()
		// .println("No environment variable SEC1_INSTANCE_URL set. Using default :
		// https://api.sec1.io");
		return DEFAULT_INSTANCE_URL;
	}

	private String getDashboardUrl(EnvVars envVars, TaskListener listener) {
		String dashboardUrl = envVars.get(DASHBOARD_URL);
		if (StringUtils.isNotBlank(dashboardUrl)) {
			listener.getLogger().println("SEC1_DASHBOARD_URL : " + dashboardUrl);
			return dashboardUrl;
		}
		return "https://unified.sec1.io";
	}

	// From script
	@Override
	public void perform(Run<?, ?> run, FilePath workspace, EnvVars env, Launcher launcher, TaskListener listener)
			throws InterruptedException, IOException {

		if (objectFactory == null) {
			objectFactory = new ObjectFactory();
		}

		printInAnsiColor = isAnsiColorPluginInstalled(run.getParent());
		this.workspaceForCli = workspace;
		this.launcherForCli = launcher;
		this.envForCli = env;

		String workingDirectory = getGitWorkingDirectory(env, listener);

		if (StringUtils.isBlank(actionOnThresholdBreached)) {
			printLogs(listener.getLogger(), "actionOnThresholdBreached is not set. Default action is fail.", "g");
		} else if (StringUtils.equalsIgnoreCase(actionOnThresholdBreached, "fail")
				|| StringUtils.equalsIgnoreCase(actionOnThresholdBreached, "unstable")
				|| StringUtils.equalsIgnoreCase(actionOnThresholdBreached, "continue")) {
			if (threshold != null) {
				getThreshold().setStatusAction(actionOnThresholdBreached);
			}
		}

		int result = performScan(run, listener, applyThreshold, workingDirectory);
		if (result != 0) {
			run.setResult(Result.UNSTABLE);
		}
	}

	public String getApiKey(Run<?, ?> run, TaskListener listener) {
		if (StringUtils.isNotBlank(apiCredentialsId)) {
			printLogs(listener.getLogger(), "Resolving API key from configured credentials.", "g");

			StringCredentials apiKeyCreds = CredentialsProvider.findCredentialById(apiCredentialsId,
					StringCredentials.class, run, Collections.emptyList());

			if (apiKeyCreds == null) {
				printLogs(listener.getLogger(), "Configured credentials not found. Trying default credentials.", "g");
				apiKeyCreds = CredentialsProvider.findCredentialById(API_KEY, StringCredentials.class, run,
						Collections.emptyList());
			}
			if (apiKeyCreds != null) {
				String apiKey = apiKeyCreds.getSecret().getPlainText();
				return apiKey;
			}
		} else {
			printLogs(listener.getLogger(), "No credentials ID configured. Using default credentials.", "g");
			StringCredentials apiKeyCreds = CredentialsProvider.findCredentialById(API_KEY, StringCredentials.class,
					run, Collections.emptyList());
			if (apiKeyCreds != null) {
				String apiKey = apiKeyCreds.getSecret().getPlainText();
				return apiKey;
			}
		}
		return null;
	}

	@Override
	public boolean requiresWorkspace() {
		// return SimpleBuildStep.super.requiresWorkspace();
		return true;
	}

	private int performScan(Run<?, ?> run, TaskListener listener, boolean applyThreshold, String workingDirectory)
			throws AbortException {
		this.runForReport = run;

		String sec1ApiKey = getApiKey(run, listener);

		if (StringUtils.isBlank(sec1ApiKey)) {
			throw new AbortException(getErrorMessageInAnsi("API Key not configured. Please check your configuration."));
		}

		this.teamIdForScan = resolveTeamId(teamId, envForCli == null ? null : envForCli.get(TEAM_ID_ENV));
		if (teamIdForScan != null) {
			printLogs(listener.getLogger(), "Scans will be filed under team " + teamIdForScan + ".", "g");
		}

		StringBuilder fossInstanceUrl = new StringBuilder();
		StringBuilder scmUrl = new StringBuilder();

		String dashboardUrl = null;
		try {
			// The step's own environment: in a pipeline it also has withEnv and environment { }
			// values, which the run's does not. Without it a server set there was ignored and
			// the scan went to the Sec1 cloud.
			EnvVars envVars = envForCli != null ? envForCli : run.getEnvironment(listener);
			fossInstanceUrl.append(getInstanceUrl(envVars, listener));
			dashboardUrl = getDashboardUrl(envVars, listener);
		} catch (IOException | InterruptedException e) {
			throw new AbortException(getErrorMessageInAnsi("Exception while getting environment variables."));
		}
		String gitUrl = null;
		if (StringUtils.isNotBlank(this.scmUrl)) {
			gitUrl = this.scmUrl;
			printLogs(listener.getLogger(), "Using configured SCM URL: " + gitUrl, "g");
		} else {
			try {
				gitUrl = parseRemoteOriginUrl(readGitMetadata(objectFactory.getGitFolderConfigPath()));
				if (StringUtils.isBlank(gitUrl)) {
					gitUrl = getGitUrl(workingDirectory);
				}
				if (StringUtils.isBlank(gitUrl)) {
					gitUrl = run.getEnvironment(listener).get("GIT_URL");
				}
			} catch (IOException | InterruptedException e) {
				logger.error("Error - Check your git configuration. ", e);
			}
			if (StringUtils.isBlank(gitUrl)) {
				throw new AbortException(
						getErrorMessageInAnsi("Unable to detect Git URL. Please configure 'scmUrl' parameter or check your git configuration."));
			}
		}
		scmUrl.append(gitUrl);
		StringBuilder appName = new StringBuilder();
		try {
			appName.append(getSubUrl(scmUrl.toString()));
		} catch (Exception ex) {
			logger.error("Error - extracting app name from url", ex);
			logger.info("Issue extracting app name from url, setting it to default");
			appName = new StringBuilder(scmUrl);
		}
		// Scans of the step's own directory (CLI / SBOM modes) are reported per
		// directory, so services built from one repository do not replace each
		// other's results. Server-side scans clone the whole repository, so the
		// directory the step runs in does not apply to them.
		String scanSubPath = resolveScanSubPath();
		StringBuilder scaAppName = new StringBuilder(
				resolveAppName(this.appName, appName.toString(), isScaSbomMode() ? scanSubPath : null));
		StringBuilder sastAppName = new StringBuilder(
				resolveAppName(this.appName, appName.toString(), isSastCliMode() ? scanSubPath : null));
		String banchName = null;
		try {
			banchName = parseHeadBranch(readGitMetadata(".git/HEAD"));
			if (StringUtils.isBlank(banchName)) {
				banchName = getGitBranch(workingDirectory);
			}
			if (StringUtils.isBlank(banchName)) {
				banchName = run.getEnvironment(listener).get("GIT_BRANCH");
			}
		} catch (Exception ex) {
			logger.error("Error - extracting branch name for scm url : {}", scmUrl, ex);
		}
		String resolvedTag = StringUtils.isNotBlank(scanTag) ? scanTag : (StringUtils.isNotBlank(banchName) ? banchName : "default");

		int scaResult = 0;
		int sastResult = 0;
		AbortException scaAbortException = null;

		if (runSca) {
			try {
				scaResult = runScaScan(fossInstanceUrl, listener, sec1ApiKey, workingDirectory, scmUrl, scaAppName,
						banchName, dashboardUrl, resolvedTag);
			} catch (InterruptedException ex) {
				Thread.currentThread().interrupt();
				throw new AbortException(getErrorMessageInAnsi("Sec1 SCA scan interrupted."));
			} catch (AbortException ex) {
				if (runSast) {
					// Save exception to re-throw after SAST scan completes
					printLogs(listener.getLogger(), "SCA scan failed: " + ex.getMessage(), "r");
					scaResult = -1;
					scaAbortException = ex;
				} else {
					throw ex;
				}
			}
		}

		if (runSast) {
			try {
				sastResult = runSastScan(fossInstanceUrl, listener, sec1ApiKey, workingDirectory, scmUrl, sastAppName,
						banchName, dashboardUrl, resolvedTag);
			} catch (InterruptedException ex) {
				printLogs(listener.getLogger(), "Error while running sast scan. Failed to wait for result.", "r");
				sastResult = -1;
			}
		}

		if (!runSca && !runSast) {
			printLogs(listener.getLogger(), "No scan type selected. Enable at least one of runSca or runSast.", "r");
		}

		// If SCA had a fatal failure, re-throw after SAST has completed
		if (scaAbortException != null) {
			throw scaAbortException;
		}

		// Return the worst result from both scans
		return Math.max(scaResult, sastResult);
	}

	private int runSastScanViaCli(StringBuilder fossInstanceUrl, TaskListener listener, String sec1ApiKey,
			StringBuilder scmUrl, StringBuilder appName, String resolvedTag, String dashboardUrl)
			throws AbortException, InterruptedException {
		printSastStartMessage(listener);

		if (workspaceForCli == null || launcherForCli == null) {
			throw new AbortException(getErrorMessageInAnsi(
					"SAST CLI mode requires a workspace and a node. Run this step on an agent."));
		}
		if (StringUtils.isBlank(cliInstallation) && StringUtils.isBlank(sastInstallation)) {
			throw new AbortException(getErrorMessageInAnsi(
					"CLI scan mode is enabled but no Sec1 CLI installation is selected. "
							+ "Configure one under Manage Jenkins > Tools and set cliInstallation."));
		}

		String executable;
		try {
			hudson.model.Computer computer = workspaceForCli.toComputer();
			Node node = computer == null ? null : computer.getNode();
			if (node == null) {
				throw new AbortException(getErrorMessageInAnsi(
						"Unable to resolve agent node for SAST CLI execution."));
			}
			if (StringUtils.isNotBlank(cliInstallation)) {
				// Unified tool: the Sec1 CLI installation carries the sec1-sast
				// engine alongside sec1-cli.
				Sec1CliInstallation cli = findCliInstallation();
				executable = cli.forNode(node, listener).forEnvironment(envForCli).getSastExecutable(launcherForCli);
			} else {
				// Legacy per-scan tool (configurations written before cliInstallation).
				Sec1SastInstallation selected = null;
				for (Sec1SastInstallation inst : getMyDescriptor().getSastInstallations()) {
					if (inst.getName().equals(sastInstallation)) {
						selected = inst;
						break;
					}
				}
				if (selected == null) {
					throw new AbortException(getErrorMessageInAnsi(
							"Sec1 SAST installation '" + sastInstallation + "' not found. "
									+ "Check Manage Jenkins > Tools."));
				}
				executable = selected.forNode(node, listener).forEnvironment(envForCli).getExecutable(launcherForCli);
			}
		} catch (IOException ex) {
			throw new AbortException(getErrorMessageInAnsi(
					"Failed to resolve sec1-sast executable on agent: " + ex.getMessage()));
		}

		if (asyncScan) {
			printLogs(listener.getLogger(),
					"asyncScan is ignored in CLI mode (the CLI runs synchronously on the agent).", "r");
		}
		if (sastIncrementalScan) {
			printLogs(listener.getLogger(),
					"sastIncrementalScan is ignored in CLI mode.", "r");
		}

		// Surface the engine version in every scan log so it is always clear
		// which engine build produced the findings (the bucket-distributed CLI
		// can drift from the server engine; see sastscanner/RELEASING.md).
		String engineVersion = resolveExecutableVersion(executable);

		listener.getLogger().println("-------------------- Sec1 SAST Scan Config --------------------");
		listener.getLogger().println("Mode                   CLI");
		listener.getLogger().println("Engine Version         "
				+ (StringUtils.isBlank(engineVersion) ? "unknown" : engineVersion));
		listener.getLogger().println("SCM Url                " + scmUrl);
		listener.getLogger().println("App Name               " + appName);
		listener.getLogger().println("Tag                    " + resolvedTag);
		listener.getLogger().println("Threshold              " + (applyThreshold ? "Enabled" : "Disabled"));
		listener.getLogger().println("Test/Vendored Files    " + (sastIncludeTestFiles ? "Included" : "Skipped"));

		FilePath reportFile = workspaceForCli.child("sec1-report.json");
		ArgumentListBuilder args = sastCliArguments(executable, reportFile.getRemote(), appName.toString(),
				workspaceForCli.getRemote(), sastIncludeTestFiles, sastCliUploadUrl(fossInstanceUrl.toString()));

		EnvVars cliEnv = new EnvVars(envForCli == null ? new EnvVars() : envForCli);
		cliEnv.put("SAST_UPLOAD_API_KEY", sec1ApiKey);
		putTeamId(cliEnv);

		ByteArrayOutputStream stdoutBuf = new ByteArrayOutputStream();
		int exitCode;
		try {
			exitCode = launcherForCli.launch()
					.cmds(args)
					.envs(cliEnv)
					.pwd(workspaceForCli)
					.stdout(new TeeOutputStream(listener.getLogger(), stdoutBuf))
					.stderr(listener.getLogger())
					.join();
		} catch (IOException ex) {
			throw new AbortException(getErrorMessageInAnsi(
					"sec1-sast CLI failed to start: " + ex.getMessage()));
		}

		// CLI exit codes: 0 = no findings, 1 = findings present, 2+ = scan failed.
		if (exitCode >= 2) {
			throw new AbortException(getErrorMessageInAnsi(
					"sec1-sast CLI exited with code " + exitCode + ". Failing the build."));
		}

		String reportId = parseReportIdFromCliOutput(stdoutBuf.toString(StandardCharsets.UTF_8));
		if (StringUtils.isBlank(reportId)) {
			throw new AbortException(getErrorMessageInAnsi(
					"Unable to parse Report ID from sec1-sast CLI output."));
		}
		listener.getLogger().println("Report Id              " + reportId);

		int result = pollSastStatusAndApplyThreshold(
				reportId, fossInstanceUrl + API_CONTEXT + SAST_STATUS_CHECK_URL, dashboardUrl, sec1ApiKey, listener);
		printSastEndMessage(listener);
		return result;
	}

	/**
	 * Where the CLI uploads its SAST report: null (the engine's default, the
	 * Sec1 cloud) unless SEC1_INSTANCE_URL names another server. The plugin
	 * then reads the report's status from that server, so the CLI must upload
	 * to it too; the engine does not read SEC1_INSTANCE_URL itself.
	 */
	static String sastCliUploadUrl(String instanceUrl) {
		String base = StringUtils.removeEnd(StringUtils.trimToEmpty(instanceUrl), "/");
		if (base.isEmpty() || StringUtils.equalsIgnoreCase(base, DEFAULT_INSTANCE_URL)) {
			return null;
		}
		return base + API_CONTEXT + SAST_REPORT_UPLOAD_URL;
	}

	/**
	 * The sec1-sast command line for a CLI-mode scan. Test, generated and
	 * vendored files are skipped by the engine unless includeTestFiles is set
	 * (--include-test-and-vendored); uploadUrl, when set, is the server the
	 * report goes to (see {@link #sastCliUploadUrl}).
	 */
	static ArgumentListBuilder sastCliArguments(String executable, String reportPath, String appName,
			String workspace, boolean includeTestFiles, String uploadUrl) {
		ArgumentListBuilder args = new ArgumentListBuilder();
		args.add(executable);
		args.add("scan");
		args.add("--scanner=sast,secrets");
		args.add("--enable-dataflow");
		if (includeTestFiles) {
			args.add("--include-test-and-vendored");
		}
		args.add("-o").add(reportPath);
		args.add("--upload-report");
		if (StringUtils.isNotBlank(uploadUrl)) {
			args.add("--upload-url").add(uploadUrl);
		}
		args.add("--app-name").add(appName);
		args.add(workspace);
		return args;
	}

	private static final java.util.regex.Pattern REPORT_ID_PATTERN =
			java.util.regex.Pattern.compile("Report ID:\\s*(\\S+)", java.util.regex.Pattern.CASE_INSENSITIVE);

	private String parseReportIdFromCliOutput(String stdout) {
		if (StringUtils.isBlank(stdout)) {
			return null;
		}
		java.util.regex.Matcher m = REPORT_ID_PATTERN.matcher(stdout);
		return m.find() ? m.group(1) : null;
	}

	private SecOneScannerPlugin.DescriptorImpl getMyDescriptor() {
		return (SecOneScannerPlugin.DescriptorImpl)
				Jenkins.get().getDescriptorOrDie(SecOneScannerPlugin.class);
	}

	/**
	 * The API-mode SAST request body: one scanRequestList entry for this
	 * repository. includeTestFiles is sent only when the option is on, so a
	 * request without it is exactly what earlier plugin versions sent.
	 */
	JSONObject buildSastScanRequest(StringBuilder scmUrl, String branchName, StringBuilder appName, String resolvedTag) {
		JSONObject requestJson = new JSONObject();
		requestJson.put("location", scmUrl);
		if (StringUtils.isNotBlank(branchName)) {
			requestJson.put("branchName", getSanitizedBranchName(branchName));
		}

		requestJson.put("appName", appName);
		requestJson.put("source", "jenkins");
		requestJson.put("tag", resolvedTag);
		requestJson.put("incremental", sastIncrementalScan);
		if (sastIncludeTestFiles) {
			requestJson.put("includeTestFiles", true);
		}

		JSONArray inputParams = new JSONArray();
		inputParams.put(requestJson);

		JSONObject inputParamsMap = new JSONObject();
		inputParamsMap.put("scanRequestList", inputParams);
		return inputParamsMap;
	}

	private int runSastScan(StringBuilder fossInstanceUrl, TaskListener listener, String sec1ApiKey,
			String workingDirectory, StringBuilder scmUrl, StringBuilder appName, String branchName,
			String dashboardUrl, String resolvedTag) throws AbortException, InterruptedException {
		if (isSastCliMode()) {
			return runSastScanViaCli(fossInstanceUrl, listener, sec1ApiKey, scmUrl, appName, resolvedTag, dashboardUrl);
		}
		printSastStartMessage(listener);
		int result = 0;

		JSONObject inputParamsMap = buildSastScanRequest(scmUrl, branchName, appName, resolvedTag);

		listener.getLogger().println("-------------------- Sec1 SAST Scan Config --------------------");
		listener.getLogger().println("SCM Url                " + scmUrl);
		listener.getLogger().println("Tag                    " + resolvedTag);
		listener.getLogger().println("Incremental Scan       " + (sastIncrementalScan ? "Enabled" : "Disabled"));
		listener.getLogger().println("Test/Vendored Files    " + (sastIncludeTestFiles ? "Included" : "Skipped"));
		listener.getLogger().println("Async Mode             " + (isAsyncFireAndForget() ? "Enabled (fire-and-forget)" : "Disabled"));
		listener.getLogger().println("Threshold              " + (applyThreshold ? "Enabled" : "Disabled"));
		if (threshold != null && applyThreshold) {
			listener.getLogger().println("Threshold Values       Critical: "
					+ (StringUtils.isNotBlank(threshold.getCriticalThreshold()) ? threshold.getCriticalThreshold()
							: "NA")
					+ ", High: "
					+ (StringUtils.isNotBlank(threshold.getHighThreshold()) ? threshold.getHighThreshold() : "NA")
					+ ", Medium: "
					+ (StringUtils.isNotBlank(threshold.getMediumThreshold()) ? threshold.getMediumThreshold() : "NA")
					+ ", Low: "
					+ (StringUtils.isNotBlank(threshold.getLowThreshold()) ? threshold.getLowThreshold() : "NA"));
		}
		String scanUrl = fossInstanceUrl + API_CONTEXT + SAST_SCAN_API;

		ScanTriggerResponse triggerResponse = triggerSastScan(scanUrl, inputParamsMap, sec1ApiKey);
		if (triggerResponse != null && triggerResponse.statusCode == 200) {
			String sastStatusCheckUrl = fossInstanceUrl + API_CONTEXT + SAST_STATUS_CHECK_URL;
			try (CloseableHttpClient client = objectFactory.createHttpClient(new URI(sastStatusCheckUrl))) {
				if (StringUtils.isNotBlank(triggerResponse.body)) {
					JSONArray responseJsonArray = new JSONArray(triggerResponse.body);
					if (responseJsonArray.length() == 0) {
						throw new AbortException(
								getErrorMessageInAnsi("Error while processing scan result. Failing the build."));
					}

					String reportId = responseJsonArray.getJSONObject(0).optString("uuid");

					if (isAsyncFireAndForget()) {
						listener.getLogger()
								.println("-------------------- Sec1 SAST Scan Result --------------------");
						listener.getLogger().println("Mode                   ASYNC (fire-and-forget)");
						listener.getLogger().println("Report Url             "
								+ dashboardUrl + "/sast-advance-dashboard/" + reportId);
						listener.getLogger().println("Status                 SUBMITTED");
						printSastEndMessage(listener);
						return result;
					}

					String scanStatus = "INITIATED";
					JSONObject responseJson = new JSONObject();
					long startTime = System.currentTimeMillis();
					long maxDuration = 30 * 60 * 1000; // 30 minutes

					HttpPost statusPost = objectFactory.createHttpPost(sastStatusCheckUrl);
					statusPost.setHeader(API_KEY_HEADER, sec1ApiKey);
					statusPost.setHeader("Content-Type", "application/json");
					statusPost.setHeader("Accept", "application/json");
					SastStatusPoll statusPoll = new SastStatusPoll(reportId, sastStatusCheckUrl, this::getErrorMessageInAnsi);

					while (!StringUtils.equalsIgnoreCase("COMPLETED", scanStatus)) {
						if (System.currentTimeMillis() - startTime > maxDuration) {
							listener.getLogger().println("-------------------- Sec1 SAST Scan Result --------------------");
							listener.getLogger().println("Report Url             " + dashboardUrl + "/sast-advance-dashboard/" + reportId);
							listener.getLogger().println("Status                 TIMED OUT");
							throw new AbortException(
									getErrorMessageInAnsi("Sec1 SAST Scan timed out after 30 minutes."));
						}

						// Sleep for 10 seconds before polling again
						try {
							Thread.sleep(10000);
						} catch (InterruptedException ie) {
							statusPost.abort();
							Thread.currentThread().interrupt();
							throw new AbortException(
									getErrorMessageInAnsi("Sec1 SAST Scan interrupted while waiting for status."));
						}

						JSONObject row = statusPoll.accept(checkSastStatus(client, statusPost, reportId),
								System.currentTimeMillis(), listener.getLogger());
						if (row == null) {
							continue;
						}
						responseJson = row;
						scanStatus = responseJson.optString("scanStatus");

						if (StringUtils.equalsIgnoreCase("SCANNING", scanStatus)) {
							listener.getLogger().println("Sec1 SAST Scan in progress...");
						} else if (scanStatus.equals("FAILED")) {
							listener.getLogger()
									.println("-------------------- Sec1 SAST Scan Result --------------------");
							listener.getLogger().println("Report Url             "
									+ dashboardUrl + "/sast-advance-dashboard/" + reportId);
							listener.getLogger().println("Status                 FAILURE");
							throw new AbortException(
									getErrorMessageInAnsi("Sec1 SAST Security Scan Finished with failures"));
						}
					}

						int critical = responseJson.optInt("critical");
						int high = responseJson.optInt("high");
						int medium = responseJson.optInt("medium");
						int low = responseJson.optInt("low");

						listener.getLogger()
								.println("-------------------- Sec1 SAST Scan Result --------------------");
						if (StringUtils.isBlank(responseJson.optString("errorMessage"))) {
							String reportUrl = dashboardUrl + "/sast-advance-dashboard/" + reportId;
							listener.getLogger().println("Vulnerabilities        Critical: " + critical
									+ ", High: " + high + ", Medium: " + medium + ", Low: " + low);
							listener.getLogger().println("Report Url             " + reportUrl);
							archiveSastReport(fossInstanceUrl.toString(), reportId, sec1ApiKey, listener);

							if (applyThreshold) {
								if (critical != 0 && threshold.getCriticalThreshold() != null
										&& NumberUtils.isDigits(threshold.getCriticalThreshold())
										&& critical >= Integer.parseInt(threshold.getCriticalThreshold())) {
									String message = "Critical Vulnerability Threshold breached. Found: " + critical + ", Allowed: " + threshold.getCriticalThreshold();
									result = failBuildOnThresholdBreach(message, listener, threshold);
								}
								if (high != 0 && threshold.getHighThreshold() != null
										&& NumberUtils.isDigits(threshold.getHighThreshold())
										&& high >= Integer.parseInt(threshold.getHighThreshold())) {
									String message = "High Vulnerability Threshold breached. Found: " + high + ", Allowed: " + threshold.getHighThreshold();
									result = failBuildOnThresholdBreach(message, listener, threshold);
								}
								if (medium != 0 && threshold.getMediumThreshold() != null
										&& NumberUtils.isDigits(threshold.getMediumThreshold())
										&& medium >= Integer.parseInt(threshold.getMediumThreshold())) {
									String message = "Medium Vulnerability Threshold breached. Found: " + medium + ", Allowed: " + threshold.getMediumThreshold();
									result = failBuildOnThresholdBreach(message, listener, threshold);
								}
								if (low != 0 && threshold.getLowThreshold() != null
										&& NumberUtils.isDigits(threshold.getLowThreshold())
										&& low >= Integer.parseInt(threshold.getLowThreshold())) {
									String message = "Low Vulnerability Threshold breached. Found: " + low + ", Allowed: " + threshold.getLowThreshold();
									result = failBuildOnThresholdBreach(message, listener, threshold);
								}
							}
						} else {
							printLogs(listener.getLogger(),
									"Error Details : " + responseJson.optString("errorMessage"), "r");
							result = 2;
						}
					} else {
						logger.info("Invalid content recevied");
						throw new AbortException(
								getErrorMessageInAnsi("Error while processing sast scan result. Failing the build."));
					}
				} catch (AbortException ex) {
				printSastEndMessage(listener);
				throw ex;
			} catch (IOException ex) {
				logger.error("SAST scan failed with IOException", ex);
				printSastEndMessage(listener);
				throw new AbortException(getErrorMessageInAnsi("Attention: Build Failed. Check configuration. " + ex.getMessage()));
			} catch (URISyntaxException e) {
				throw new AbortException(getErrorMessageInAnsi("Attention: Check configured Sec1 API url."));
			}
		} else {
			logger.error("SAST scan submission failed: {}", submissionFailure(triggerResponse, scanUrl));
			throw new AbortException(getErrorMessageInAnsi(
					"SAST scan submission failed: " + submissionFailure(triggerResponse, scanUrl) + " Failing the build."));
		}

		printSastEndMessage(listener);
		return result;
	}

	/**
	 * Downloads the SAST report (comprehensive) in the configured format and
	 * archives it with the build when archiveReport is set. The server
	 * generates it on request.
	 */
	private void archiveSastReport(String fossInstanceUrl, String reportId, String sec1ApiKey, TaskListener listener) {
		JSONObject payload = new JSONObject();
		payload.put("reportId", reportId);
		payload.put("reportType", "comprehensive");
		boolean excel = isExcelReport();
		if (excel) {
			payload.put("format", REPORT_FORMAT_EXCEL);
		}
		archiveReportFile("SAST", fossInstanceUrl + API_CONTEXT + SAST_REPORT_API, payload.toString(),
				excel ? SAST_REPORT_EXCEL_FILE : SAST_REPORT_FILE, sec1ApiKey, listener);
	}

	/** Same for the SCA Security Assessment PDF. */
	/**
	 * Evaluates the finished SCA report against the organisation's SCA policy (or the
	 * repository override) on the Sec1 server, logs any violations and applies the
	 * policy's action: FAIL aborts the build, UNSTABLE returns 2, CONTINUE returns 0.
	 * A server that cannot evaluate (older server, network error) only warns, so
	 * builds keep working while servers are upgraded.
	 */
	int enforceScaPolicy(String fossInstanceUrl, String reportId, String sec1ApiKey, TaskListener listener)
			throws AbortException {
		if (skipPolicy || StringUtils.isBlank(reportId)) {
			return 0;
		}
		String url = fossInstanceUrl + API_CONTEXT + SCA_POLICY_EVALUATE_URL;
		JSONObject result;
		try (CloseableHttpClient client = objectFactory.createHttpClient(new URI(url))) {
			HttpPost post = objectFactory.createHttpPost(url);
			post.setHeader(API_KEY_HEADER, sec1ApiKey);
			post.setHeader("Content-Type", "application/json");
			post.setEntity(new StringEntity(new JSONObject().put("reportId", reportId).toString(), StandardCharsets.UTF_8));
			try (CloseableHttpResponse response = client.execute(post)) {
				int status = response.getStatusLine().getStatusCode();
				String body = response.getEntity() != null
						? EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8) : "";
				if (status != 200) {
					listener.getLogger().println("WARNING: SCA policy could not be evaluated (HTTP " + status
							+ "). The build result is not affected.");
					return 0;
				}
				result = new JSONObject(body);
			}
		} catch (IOException | URISyntaxException | RuntimeException e) {
			logger.error("SCA policy evaluation failed", e);
			listener.getLogger().println("WARNING: SCA policy could not be evaluated (" + e.getClass().getSimpleName()
					+ "). The build result is not affected.");
			return 0;
		}

		if (!result.optBoolean("policyApplied")) {
			listener.getLogger().println("Policy                 None configured");
			return 0;
		}
		String source = result.optString("policySource", "organisation");
		if (!result.optBoolean("breached")) {
			listener.getLogger().println("Policy                 Passed (" + source + " policy)");
			return 0;
		}

		listener.getLogger().println("-------------------- Sec1 SCA Policy Violations --------------------");
		JSONArray severity = result.optJSONArray("severityViolations");
		for (int i = 0; severity != null && i < severity.length(); i++) {
			JSONObject v = severity.getJSONObject(i);
			listener.getLogger().println("Severity               " + v.optString("severity") + ": " + v.optLong("count")
					+ " found, policy allows " + v.optLong("max"));
		}
		JSONArray licences = result.optJSONArray("licenseViolations");
		int shown = licences == null ? 0 : Math.min(20, licences.length());
		for (int i = 0; i < shown; i++) {
			JSONObject v = licences.getJSONObject(i);
			JSONArray ids = v.optJSONArray("licenses");
			listener.getLogger().println("License                " + v.optString("purl") + "  "
					+ (ids == null || ids.length() == 0 ? "unknown" : ids.join(", ").replace("\"", "")) + "  ("
					+ v.optString("reason") + ")");
		}
		int more = result.optInt("licenseViolationTotal", shown) - shown;
		if (more > 0) {
			listener.getLogger().println("License                ...and " + more + " more; see the report.");
		}

		String message = "SCA policy breached (" + source + " policy).";
		String action = result.optString("action", "FAIL");
		if (StringUtils.equalsIgnoreCase(action, "UNSTABLE")) {
			printLogs(listener.getLogger(), message, "r");
			return 2;
		}
		if (StringUtils.equalsIgnoreCase(action, "CONTINUE")) {
			listener.getLogger().println(message);
			return 0;
		}
		throw new AbortException(getErrorMessageInAnsi(message + " Failing the build."));
	}

	/**
	 * The SCA report in the configured format: the SCA Security Assessment PDF,
	 * or the scan's vulnerability list as Excel.
	 */
	private void archiveScaReport(String fossInstanceUrl, String reportId, String sec1ApiKey, TaskListener listener) {
		boolean excel = isExcelReport();
		if (archiveReport && StringUtils.isBlank(reportId)) {
			listener.getLogger().println("WARNING: SCA " + (excel ? "Excel" : "PDF")
					+ " report not archived: no report id. The build result is not affected.");
			return;
		}
		String reportBase = fossInstanceUrl + API_CONTEXT + "/foss/report/" + reportId;
		if (excel) {
			archiveReportFile("SCA", reportBase + "/excel", null, SCA_REPORT_EXCEL_FILE, sec1ApiKey, listener);
		} else {
			archiveReportFile("SCA", reportBase + "/pdf?type=sca-security-assessment", "", SCA_REPORT_FILE, sec1ApiKey,
					listener);
		}
	}

	/** The report id at the end of a dashboard report URL, or null. */
	static String reportIdFromUrl(String reportUrl) {
		java.util.regex.Matcher m = REPORT_URL_ID.matcher(StringUtils.defaultString(reportUrl).trim());
		return m.find() ? m.group(1) : null;
	}

	/**
	 * Downloads one report and archives it with the build. A null jsonBody
	 * means GET, anything else is POSTed as JSON. The file name's extension
	 * (.pdf or .xlsx) says which format the reply must be in. Failures only
	 * warn: they never change the build result.
	 */
	private void archiveReportFile(String scan, String reportUrl, String jsonBody, String fileName, String sec1ApiKey,
			TaskListener listener) {
		if (!archiveReport) {
			return;
		}
		boolean excel = fileName.endsWith(".xlsx");
		String report = scan + (excel ? " Excel" : " PDF") + " report";
		if (runForReport == null || workspaceForCli == null || launcherForCli == null) {
			listener.getLogger().println("WARNING: " + report + " not archived: no workspace. The build result is not affected.");
			return;
		}
		listener.getLogger().println("Downloading " + report + "...");
		try (CloseableHttpClient client = objectFactory.createHttpClient(new URI(reportUrl))) {
			HttpRequestBase request;
			if (jsonBody == null) {
				request = objectFactory.createHttpGet(reportUrl);
			} else {
				HttpPost post = objectFactory.createHttpPost(reportUrl);
				post.setHeader("Content-Type", "application/json");
				post.setEntity(new StringEntity(jsonBody, StandardCharsets.UTF_8));
				request = post;
			}
			request.setHeader(API_KEY_HEADER, sec1ApiKey);
			request.setHeader("Accept", excel ? EXCEL_MIME_TYPE : "application/pdf");
			try (CloseableHttpResponse response = client.execute(request)) {
				int status = response.getStatusLine().getStatusCode();
				byte[] body = response.getEntity() != null ? EntityUtils.toByteArray(response.getEntity()) : new byte[0];
				if (status != 200) {
					listener.getLogger().println("WARNING: " + report + " not archived: HTTP " + status + " "
							+ StringUtils.abbreviate(new String(body, StandardCharsets.UTF_8).trim(), 200)
							+ ". The build result is not affected.");
					return;
				}
				if (!(excel ? isXlsx(body) : isPdf(body))) {
					listener.getLogger().println("WARNING: " + report + " not archived: the server did not return "
							+ (excel ? "an Excel file" : "a PDF") + ". The build result is not affected.");
					return;
				}
				workspaceForCli.child(fileName).copyFrom(new java.io.ByteArrayInputStream(body));
				runForReport.pickArtifactManager().archive(workspaceForCli, launcherForCli,
						jenkins.util.BuildListenerAdapter.wrap(listener), Collections.singletonMap(fileName, fileName));
				listener.getLogger().println("Report Archived        " + fileName + " (" + (body.length / 1024) + " KB)");
			}
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			listener.getLogger().println("WARNING: " + report + " not archived: interrupted.");
		} catch (IOException | URISyntaxException | RuntimeException e) {
			logger.error(report + " download failed", e);
			listener.getLogger().println("WARNING: " + report + " not archived (" + e.getClass().getSimpleName()
					+ (e.getMessage() != null ? ": " + e.getMessage() : "") + "). The build result is not affected.");
		}
	}

	static boolean isPdf(byte[] body) {
		return body.length >= 5 && new String(body, 0, 5, StandardCharsets.ISO_8859_1).equals("%PDF-");
	}

	/** An .xlsx file is a zip archive: it starts with the local file header PK\3\4. */
	static boolean isXlsx(byte[] body) {
		return body.length >= 4 && body[0] == 'P' && body[1] == 'K' && body[2] == 3 && body[3] == 4;
	}

	private String getSanitizedBranchName(String branchName) {
		if (branchName != null && branchName.startsWith("origin/")) {
			branchName = branchName.substring("origin/".length());
		}
		return branchName;
	}

	private int pollSastStatusAndApplyThreshold(String reportId, String sastStatusCheckUrl, String dashboardUrl,
			String sec1ApiKey, TaskListener listener) throws AbortException {
		int result = 0;
		try (CloseableHttpClient client = objectFactory.createHttpClient(new URI(sastStatusCheckUrl))) {
			String scanStatus = "INITIATED";
			JSONObject responseJson = new JSONObject();
			long startTime = System.currentTimeMillis();
			long maxDuration = 30 * 60 * 1000; // 30 minutes

			HttpPost statusPost = objectFactory.createHttpPost(sastStatusCheckUrl);
			statusPost.setHeader(API_KEY_HEADER, sec1ApiKey);
			statusPost.setHeader("Content-Type", "application/json");
			statusPost.setHeader("Accept", "application/json");
			SastStatusPoll statusPoll = new SastStatusPoll(reportId, sastStatusCheckUrl, this::getErrorMessageInAnsi);

			while (!StringUtils.equalsIgnoreCase("COMPLETED", scanStatus)) {
				if (System.currentTimeMillis() - startTime > maxDuration) {
					listener.getLogger().println("-------------------- Sec1 SAST Scan Result --------------------");
					listener.getLogger().println("Report Url             " + dashboardUrl + "/sast-advance-dashboard/" + reportId);
					listener.getLogger().println("Status                 TIMED OUT");
					throw new AbortException(
							getErrorMessageInAnsi("Sec1 SAST Scan timed out after 30 minutes."));
				}

				try {
					Thread.sleep(10000);
				} catch (InterruptedException ie) {
					statusPost.abort();
					Thread.currentThread().interrupt();
					throw new AbortException(
							getErrorMessageInAnsi("Sec1 SAST Scan interrupted while waiting for status."));
				}

				JSONObject row = statusPoll.accept(checkSastStatus(client, statusPost, reportId),
						System.currentTimeMillis(), listener.getLogger());
				if (row == null) {
					continue;
				}
				responseJson = row;
				scanStatus = responseJson.optString("scanStatus");

				if (StringUtils.equalsIgnoreCase("SCANNING", scanStatus)) {
					listener.getLogger().println("Sec1 SAST Scan in progress...");
				} else if (scanStatus.equals("FAILED")) {
					listener.getLogger().println("-------------------- Sec1 SAST Scan Result --------------------");
					listener.getLogger().println("Report Url             "
							+ dashboardUrl + "/sast-advance-dashboard/" + reportId);
					listener.getLogger().println("Status                 FAILURE");
					throw new AbortException(
							getErrorMessageInAnsi("Sec1 SAST Security Scan Finished with failures"));
				}
			}

			int critical = responseJson.optInt("critical");
			int high = responseJson.optInt("high");
			int medium = responseJson.optInt("medium");
			int low = responseJson.optInt("low");

			listener.getLogger().println("-------------------- Sec1 SAST Scan Result --------------------");
			if (StringUtils.isBlank(responseJson.optString("errorMessage"))) {
				String reportUrl = dashboardUrl + "/sast-advance-dashboard/" + reportId;
				listener.getLogger().println("Vulnerabilities        Critical: " + critical
						+ ", High: " + high + ", Medium: " + medium + ", Low: " + low);
				listener.getLogger().println("Report Url             " + reportUrl);
				archiveSastReport(StringUtils.substringBefore(sastStatusCheckUrl, API_CONTEXT + SAST_STATUS_CHECK_URL),
						reportId, sec1ApiKey, listener);

				if (applyThreshold && threshold != null) {
					if (critical != 0 && threshold.getCriticalThreshold() != null
							&& NumberUtils.isDigits(threshold.getCriticalThreshold())
							&& critical >= Integer.parseInt(threshold.getCriticalThreshold())) {
						result = failBuildOnThresholdBreach(
								"Critical Vulnerability Threshold breached. Found: " + critical
										+ ", Allowed: " + threshold.getCriticalThreshold(),
								listener, threshold);
					}
					if (high != 0 && threshold.getHighThreshold() != null
							&& NumberUtils.isDigits(threshold.getHighThreshold())
							&& high >= Integer.parseInt(threshold.getHighThreshold())) {
						result = failBuildOnThresholdBreach(
								"High Vulnerability Threshold breached. Found: " + high
										+ ", Allowed: " + threshold.getHighThreshold(),
								listener, threshold);
					}
					if (medium != 0 && threshold.getMediumThreshold() != null
							&& NumberUtils.isDigits(threshold.getMediumThreshold())
							&& medium >= Integer.parseInt(threshold.getMediumThreshold())) {
						result = failBuildOnThresholdBreach(
								"Medium Vulnerability Threshold breached. Found: " + medium
										+ ", Allowed: " + threshold.getMediumThreshold(),
								listener, threshold);
					}
					if (low != 0 && threshold.getLowThreshold() != null
							&& NumberUtils.isDigits(threshold.getLowThreshold())
							&& low >= Integer.parseInt(threshold.getLowThreshold())) {
						result = failBuildOnThresholdBreach(
								"Low Vulnerability Threshold breached. Found: " + low
										+ ", Allowed: " + threshold.getLowThreshold(),
								listener, threshold);
					}
				}
			} else {
				printLogs(listener.getLogger(),
						"Error Details : " + responseJson.optString("errorMessage"), "r");
				result = 2;
			}
		} catch (AbortException ex) {
			throw ex;
		} catch (IOException ex) {
			logger.error("SAST status polling failed with IOException", ex);
			throw new AbortException(getErrorMessageInAnsi(
					"Attention: Build Failed. Check configuration. " + ex.getMessage()));
		} catch (URISyntaxException e) {
			throw new AbortException(getErrorMessageInAnsi("Attention: Check configured Sec1 API url."));
		}
		return result;
	}

	private ScanTriggerResponse triggerSastScan(String apiUrl, JSONObject inputParamsMap, String sec1ApiKey) {
		try (CloseableHttpClient client = objectFactory.createHttpClient(new URI(apiUrl))) {
			HttpPost httpPost = objectFactory.createHttpPost(apiUrl);
			httpPost.addHeader(API_KEY_HEADER, sec1ApiKey);
			addTeamHeader(httpPost);
			httpPost.setHeader("Content-Type", "application/json");
			httpPost.setHeader("Accept", "application/json");
			httpPost.setEntity(new StringEntity(inputParamsMap.toString(), StandardCharsets.UTF_8));

			try (CloseableHttpResponse response = client.execute(httpPost)) {
				int status = response.getStatusLine().getStatusCode();
				String body = response.getEntity() != null
						? EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8)
						: null;
				return new ScanTriggerResponse(status, body);
			}
		} catch (IOException e) {
			logger.error("Issue while connecting to api.", e);
		} catch (URISyntaxException e) {
			logger.error("Check configured Sec1 API url => {}", apiUrl, e);
		}
		return null;
	}

	public String getGitBranch(String repositoryPath) throws IOException {
		if (StringUtils.isBlank(repositoryPath)) {
			return null;
		}
		Path headFilePath = Paths.get(repositoryPath, ".git", "HEAD");
		if (!Files.exists(headFilePath)) {
			return null;
		}
		return parseHeadBranch(Files.readString(headFilePath, StandardCharsets.UTF_8));
	}

	/* "ref: refs/heads/feature/x" -> "feature/x"; a detached HEAD (bare sha) has no branch. */
	String parseHeadBranch(String headContent) {
		if (StringUtils.isBlank(headContent)) {
			return null;
		}
		String head = headContent.trim();
		if (!head.startsWith("ref:")) {
			return null;
		}
		String ref = head.substring("ref:".length()).trim();
		return ref.startsWith("refs/heads/") ? ref.substring("refs/heads/".length()) : ref;
	}

	private int runScaScan(StringBuilder fossInstanceUrl, TaskListener listener, String sec1ApiKey,
			String workingDirectory, StringBuilder scmUrl, StringBuilder appName,
			String branchName, String dashboardUrl, String resolvedTag)
			throws AbortException, InterruptedException {

		if (isScaSbomMode()) {
			return runScaSbomScan(fossInstanceUrl, listener, sec1ApiKey, scmUrl, appName, branchName, resolvedTag);
		}

		printScaStartMessage(listener);

		int result = 0;

		String scanUrl = fossInstanceUrl + API_CONTEXT + SCA_SCAN_API;
		JSONObject rquestJson = new JSONObject();
		JSONArray scanRequestList = new JSONArray();

		JSONObject inputParamsMap = new JSONObject();
		inputParamsMap.put("location", scmUrl);
		inputParamsMap.put("appName", appName);
		inputParamsMap.put("source", "jenkins");
		inputParamsMap.put("tag", resolvedTag);
		if (StringUtils.isNotBlank(branchName)) {
			inputParamsMap.put("branchName", getSanitizedBranchName(branchName));
		}

		scanRequestList.put(inputParamsMap);
		rquestJson.put("scanRequestList", scanRequestList);

		listener.getLogger().println("-------------------- Sec1 SCA Scan Config --------------------");
		listener.getLogger().println("SCM Url                " + scmUrl);
		listener.getLogger().println("Tag                    " + resolvedTag);
		listener.getLogger().println("Async Mode             " + (isAsyncFireAndForget() ? "Enabled (fire-and-forget)" : "Disabled"));
		listener.getLogger().println("Threshold              " + (applyThreshold ? "Enabled" : "Disabled"));
		if (threshold != null && applyThreshold) {
			listener.getLogger().println("Threshold Values       Critical: "
					+ (StringUtils.isNotBlank(threshold.getCriticalThreshold()) ? threshold.getCriticalThreshold()
							: "NA")
					+ ", High: "
					+ (StringUtils.isNotBlank(threshold.getHighThreshold()) ? threshold.getHighThreshold() : "NA")
					+ ", Medium: "
					+ (StringUtils.isNotBlank(threshold.getMediumThreshold()) ? threshold.getMediumThreshold() : "NA")
					+ ", Low: "
					+ (StringUtils.isNotBlank(threshold.getLowThreshold()) ? threshold.getLowThreshold() : "NA"));
		}

		ScanTriggerResponse triggerResponse = triggerScaScan(scanUrl, rquestJson.toString(), sec1ApiKey);
		if (triggerResponse != null && triggerResponse.statusCode == 200) {
			String scaStatusCheckUrl = fossInstanceUrl + API_CONTEXT + SCA_STATUS_CHECK_URL;
			try (CloseableHttpClient client = objectFactory.createHttpClient(new URI(scaStatusCheckUrl))) {
				if (StringUtils.isNotBlank(triggerResponse.body)) {
					JSONArray responseJsonArray = new JSONArray(triggerResponse.body);
					if (responseJsonArray.length() == 0) {
						throw new AbortException(
								getErrorMessageInAnsi("Error while processing scan result. Failing the build."));
					}

					String reportId = responseJsonArray.getJSONObject(0).optString("uuid");

					if (isAsyncFireAndForget()) {
						listener.getLogger()
								.println("-------------------- Sec1 SCA Scan Result --------------------");
						listener.getLogger().println("Mode                   ASYNC (fire-and-forget)");
						listener.getLogger().println("Report Url             "
								+ dashboardUrl + "/dashboard-scan-details/" + reportId);
						listener.getLogger().println("Status                 SUBMITTED");
						printScaEndMessage(listener);
						return result;
					}

					String scanStatus = "INITIATED";
					long startTime = System.currentTimeMillis();
					long maxDuration = 30 * 60 * 1000; // 30 minutes

					HttpPost statusPost = objectFactory.createHttpPost(scaStatusCheckUrl);
					statusPost.setHeader(API_KEY_HEADER, sec1ApiKey);
					statusPost.setHeader("Content-Type", "application/json");
					statusPost.setHeader("Accept", "application/json");
					JSONObject responseJson = null;
					while (!StringUtils.equalsIgnoreCase("COMPLETED", scanStatus)) {
						if (System.currentTimeMillis() - startTime > maxDuration) {
							listener.getLogger().println("-------------------- Sec1 SCA Scan Result --------------------");
							listener.getLogger().println("Report Url             " + dashboardUrl + "/dashboard-scan-details/" + reportId);
							listener.getLogger().println("Status                 TIMED OUT");
							throw new AbortException(
									getErrorMessageInAnsi("Sec1 SCA Scan timed out after 30 minutes."));
						}

						// Sleep for 10 seconds before polling again
						try {
							Thread.sleep(10000);
						} catch (InterruptedException ie) {
							statusPost.abort();
							Thread.currentThread().interrupt();
							throw new AbortException(
									getErrorMessageInAnsi("Sec1 SCA Scan interrupted while waiting for status."));
						}

						JSONArray reportIdArray = new JSONArray();
						reportIdArray.put(reportId);
						statusPost.setEntity(new StringEntity(reportIdArray.toString()));

						try (CloseableHttpResponse statusResponse = client.execute(statusPost)) {
							String statusContent = statusResponse.getEntity() != null
									? EntityUtils.toString(statusResponse.getEntity(), StandardCharsets.UTF_8)
									: "";
							responseJson = new JSONObject(statusContent);
						}
						scanStatus = responseJson.getJSONObject(reportId).getString("status");
						if (!StringUtils.equalsIgnoreCase("FAILED", scanStatus)
								&& !StringUtils.equalsIgnoreCase("COMPLETED", scanStatus)) {
							listener.getLogger().println("Sec1 SCA Scan in progress...");
						} else if (scanStatus.equals("FAILED")) {
							JSONObject scanResult = responseJson.getJSONObject(reportId)
									.optJSONObject("scannerResponseEntity");
							listener.getLogger()
									.println("-------------------- Sec1 SCA Scan Result --------------------");
							if (scanResult != null) {
								listener.getLogger()
										.println("Report Url             " + scanResult.optString("reportUrl"));
							}
							listener.getLogger().println("Status                 FAILURE");
							throw new AbortException(
									getErrorMessageInAnsi("Sec1 SCA Security Scan Finished with failures"));
						}
					}
					if (responseJson != null) {
						JSONObject scanResult = responseJson.getJSONObject(reportId)
								.optJSONObject("scannerResponseEntity");
						if (scanResult != null && scanResult.has("cveCountDetails")) {
							int critical = scanResult.optJSONObject("cveCountDetails") != null
									? scanResult.getJSONObject("cveCountDetails").optInt("CRITICAL")
									: 0;
							int high = scanResult.optJSONObject("cveCountDetails") != null
									? scanResult.getJSONObject("cveCountDetails").optInt("HIGH")
									: 0;
							int medium = scanResult.optJSONObject("cveCountDetails") != null
									? scanResult.getJSONObject("cveCountDetails").optInt("MEDIUM")
									: 0;
							int low = scanResult.optJSONObject("cveCountDetails") != null
									? scanResult.getJSONObject("cveCountDetails").optInt("LOW")
									: 0;

							listener.getLogger()
									.println("-------------------- Sec1 SCA Scan Result --------------------");
							if (StringUtils.isBlank(scanResult.optString("errorMessage"))) {
								listener.getLogger().println("Vulnerabilities        Critical: " + critical
										+ ", High: " + high + ", Medium: " + medium + ", Low: " + low);
								listener.getLogger().println("Status                 " + scanResult.optString("overallRagStatus").toUpperCase());
								listener.getLogger()
										.println("Report Url             " + scanResult.optString("reportUrl"));
								archiveScaReport(fossInstanceUrl.toString(), reportId, sec1ApiKey, listener);

								if (applyThreshold) {
									try {
										if (critical != 0 && threshold.getCriticalThreshold() != null
												&& NumberUtils.isDigits(threshold.getCriticalThreshold())
												&& critical >= Integer.parseInt(threshold.getCriticalThreshold())) {
											String message = "Critical Vulnerability Threshold breached. Found: " + critical + ", Allowed: " + threshold.getCriticalThreshold();
											result = failBuildOnThresholdBreach(message, listener, threshold);
										}
										if (high != 0 && threshold.getHighThreshold() != null
												&& NumberUtils.isDigits(threshold.getHighThreshold())
												&& high >= Integer.parseInt(threshold.getHighThreshold())) {
											String message = "High Vulnerability Threshold breached. Found: " + high + ", Allowed: " + threshold.getHighThreshold();
											result = failBuildOnThresholdBreach(message, listener, threshold);
										}
										if (medium != 0 && threshold.getMediumThreshold() != null
												&& NumberUtils.isDigits(threshold.getMediumThreshold())
												&& medium >= Integer.parseInt(threshold.getMediumThreshold())) {
											String message = "Medium Vulnerability Threshold breached. Found: " + medium + ", Allowed: " + threshold.getMediumThreshold();
											result = failBuildOnThresholdBreach(message, listener, threshold);
										}
										if (low != 0 && threshold.getLowThreshold() != null
												&& NumberUtils.isDigits(threshold.getLowThreshold())
												&& low >= Integer.parseInt(threshold.getLowThreshold())) {
											String message = "Low Vulnerability Threshold breached. Found: " + low + ", Allowed: " + threshold.getLowThreshold();
											result = failBuildOnThresholdBreach(message, listener, threshold);
										}
									} catch (AbortException ex) {
										throw new AbortException(getErrorMessageInAnsi(
												"Attention: Build Failed because of vulnerability threshold level breached for sca."));
									}
								}
								int policyResult = enforceScaPolicy(fossInstanceUrl.toString(), reportId, sec1ApiKey, listener);
								if (policyResult != 0) {
									result = policyResult;
								}
							} else {
								printLogs(listener.getLogger(),
										"Error Details : " + scanResult.optString("errorMessage"), "r");
								result = 2;
							}
						}
					}
				} else {
					logger.info("Invalid content recevied");
					throw new AbortException(
							getErrorMessageInAnsi("Error while processing scan result. Failing the build."));
				}
			} catch (AbortException ex) {
				throw ex;
			} catch (ConnectionClosedException ex) {
				logger.info("Attention: Connectivity issue. Please try again.", ex);
				throw new AbortException(getErrorMessageInAnsi("Attention: Connectivity issue. Please try again."));
			} catch (IOException e) {
				logger.info("Build Failed. Check configuration.", e);
				throw new AbortException(getErrorMessageInAnsi("Attention: Build Failed. Check configuration."));
			} catch (URISyntaxException e) {
				throw new AbortException(getErrorMessageInAnsi("Attention: Check configured Sec1 API url."));
			}
		} else {
			logger.error("SCA scan submission failed: {}", submissionFailure(triggerResponse, scanUrl));
			throw new AbortException(getErrorMessageInAnsi(
					"SCA scan submission failed: " + submissionFailure(triggerResponse, scanUrl) + " Failing the build."));
		}
		printScaEndMessage(listener);
		return result;
	}

	private void printLogs(PrintStream logger, String message, String color) {
		if (printInAnsiColor) {
			if (StringUtils.isNotBlank(color)) {
				switch (color) {
				case "g":
					logger.println("\u001B[32m" + message + "\u001B[0m");
					break;
				case "r":
					logger.println("\u001B[31m" + message + "\u001B[0m");
					break;
				default:
					logger.println(message);
					break;
				}
			} else {
				logger.println(message);
			}
		} else {
			logger.println(message);
		}
	}

	private String getErrorMessageInAnsi(String message) {
		if (printInAnsiColor) {
			return "\u001B[31m" + message + "\u001B[0m";
		}
		return message;
	}

	/*
	 * SBOM mode: uploads a pre-generated CycloneDX SBOM from the workspace to
	 * /scan/file. Dependency resolution already happened in the build (with
	 * the build's own registry credentials), so the Sec1 server never needs
	 * SCM access or reachability to private artifact registries. The endpoint
	 * responds synchronously with the vulnerability counts - no polling.
	 */
	private int runScaSbomScan(StringBuilder fossInstanceUrl, TaskListener listener, String sec1ApiKey,
			StringBuilder scmUrl, StringBuilder appName, String branchName, String resolvedTag)
			throws AbortException, InterruptedException {

		printScaStartMessage(listener);

		if (workspaceForCli == null) {
			throw new AbortException(getErrorMessageInAnsi(
					"SCA SBOM mode requires a workspace. Run this step on an agent."));
		}
		if (StringUtils.isBlank(sbomFile)) {
			// No pre-generated SBOM: let the Sec1 CLI generate and upload it.
			return runScaSbomViaCli(fossInstanceUrl, listener, sec1ApiKey, scmUrl, appName, branchName, resolvedTag);
		}

		byte[] sbomBytes;
		String sbomFileName;
		try {
			FilePath sbom = workspaceForCli.child(sbomFile);
			if (!sbom.exists()) {
				throw new AbortException(getErrorMessageInAnsi("SBOM file not found in workspace: " + sbomFile
						+ ". Generate it before this step, or remove sbomFile to let the Sec1 CLI generate it."));
			}
			sbomFileName = sbom.getName();
			try (InputStream in = sbom.read(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
				byte[] buffer = new byte[8192];
				int read;
				while ((read = in.read(buffer)) != -1) {
					out.write(buffer, 0, read);
				}
				sbomBytes = out.toByteArray();
			}
		} catch (AbortException ex) {
			throw ex;
		} catch (IOException | InterruptedException ex) {
			throw new AbortException(getErrorMessageInAnsi("Unable to read SBOM file: " + ex.getMessage()));
		}

		JSONObject requestJson = new JSONObject();
		requestJson.put("source", "jenkins");
		requestJson.put("location", scmUrl.toString());
		requestJson.put("appName", appName.toString());
		requestJson.put("tag", resolvedTag);
		requestJson.put("dirScan", false);
		// Explicit subAssetType keeps asset classification AND tells the server
		// to scan the uploaded SBOM. Without it the server derives the URL type
		// itself and, when the user has a stored SCM token, diverts to a clone
		// scan - defeating the purpose of SBOM mode.
		requestJson.put("subAssetType", deriveSubAssetType(scmUrl.toString()));
		if (StringUtils.isNotBlank(branchName)) {
			requestJson.put("branch", getSanitizedBranchName(branchName));
		}

		listener.getLogger().println("-------------------- Sec1 SCA Scan Config --------------------");
		listener.getLogger().println("Mode                   SBOM UPLOAD");
		listener.getLogger().println("SBOM File              " + sbomFile);
		listener.getLogger().println("SCM Url                " + scmUrl);
		listener.getLogger().println("App Name               " + appName);
		listener.getLogger().println("Tag                    " + resolvedTag);
		listener.getLogger().println("Threshold              " + (applyThreshold ? "Enabled" : "Disabled"));
		if (asyncScan) {
			printLogs(listener.getLogger(),
					"asyncScan is ignored in SBOM mode (the scan responds synchronously).", "r");
		}

		String boundary = "----Sec1SbomBoundary" + System.currentTimeMillis();
		byte[] body;
		try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
			String filePartHeader = "--" + boundary + "\r\n"
					+ "Content-Disposition: form-data; name=\"file\"; filename=\"" + sbomFileName + "\"\r\n"
					+ "Content-Type: application/json\r\n\r\n";
			String requestPart = "\r\n--" + boundary + "\r\n"
					+ "Content-Disposition: form-data; name=\"request\"\r\n\r\n"
					+ requestJson.toString() + "\r\n--" + boundary + "--\r\n";
			out.write(filePartHeader.getBytes(StandardCharsets.UTF_8));
			out.write(sbomBytes);
			out.write(requestPart.getBytes(StandardCharsets.UTF_8));
			body = out.toByteArray();
		} catch (IOException ex) {
			throw new AbortException(getErrorMessageInAnsi("Failed to build SBOM upload request: " + ex.getMessage()));
		}

		String scanUrl = fossInstanceUrl + API_CONTEXT + "/foss/scan/file";
		int result = 0;
		try (CloseableHttpClient client = objectFactory.createHttpClient(new URI(scanUrl))) {
			HttpPost post = objectFactory.createHttpPost(scanUrl);
			post.setHeader(API_KEY_HEADER, sec1ApiKey);
			addTeamHeader(post);
			post.setHeader("Content-Type", "multipart/form-data; boundary=" + boundary);
			post.setHeader("Accept", "application/json");
			post.setEntity(new ByteArrayEntity(body));

			try (CloseableHttpResponse response = client.execute(post)) {
				int statusCode = response.getStatusLine().getStatusCode();
				String content = response.getEntity() != null
						? EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8)
						: "";
				if (statusCode != 200) {
					String refusal = teamRefusal(teamIdForScan, statusCode, content);
					throw new AbortException(getErrorMessageInAnsi(refusal != null
							? "SBOM scan refused: " + refusal + " Check the teamId setting."
							: "SBOM scan failed with HTTP " + statusCode + ". " + content));
				}
				JSONObject responseJson = new JSONObject(content);
				listener.getLogger().println("-------------------- Sec1 SCA Scan Result --------------------");
				if (StringUtils.isNotBlank(responseJson.optString("errorMessage"))) {
					listener.getLogger().println("Status                 FAILURE");
					throw new AbortException(getErrorMessageInAnsi(
							"SBOM scan error: " + responseJson.optString("errorMessage")));
				}
				if (StringUtils.equalsIgnoreCase("FAILED", responseJson.optString("status"))) {
					listener.getLogger().println("Status                 FAILURE");
					throw new AbortException(getErrorMessageInAnsi("Sec1 SCA Security Scan Finished with failures"));
				}

				JSONObject counts = responseJson.optJSONObject("cveCountDetails");
				int critical = counts != null ? counts.optInt("CRITICAL") : 0;
				int high = counts != null ? counts.optInt("HIGH") : 0;
				int medium = counts != null ? counts.optInt("MEDIUM") : 0;
				int low = counts != null ? counts.optInt("LOW") : 0;

				listener.getLogger().println("Vulnerabilities        Critical: " + critical + ", High: " + high
						+ ", Medium: " + medium + ", Low: " + low);
				listener.getLogger().println("Report Url             " + responseJson.optString("reportUrl"));
				archiveScaReport(fossInstanceUrl.toString(), StringUtils.defaultIfBlank(responseJson.optString("reportId"),
						reportIdFromUrl(responseJson.optString("reportUrl"))), sec1ApiKey, listener);

				result = applyScaThresholdChecks(critical, high, medium, low, listener);
				int policyResult = enforceScaPolicy(fossInstanceUrl.toString(), StringUtils.defaultIfBlank(
						responseJson.optString("reportId"), reportIdFromUrl(responseJson.optString("reportUrl"))),
						sec1ApiKey, listener);
				if (policyResult != 0) {
					result = policyResult;
				}
			}
		} catch (AbortException ex) {
			printScaEndMessage(listener);
			throw ex;
		} catch (IOException ex) {
			logger.error("SBOM scan failed with IOException", ex);
			printScaEndMessage(listener);
			throw new AbortException(
					getErrorMessageInAnsi("Attention: Build Failed. Check configuration. " + ex.getMessage()));
		} catch (URISyntaxException e) {
			throw new AbortException(getErrorMessageInAnsi("Attention: Check configured Sec1 API url."));
		}

		printScaEndMessage(listener);
		return result;
	}

	private Sec1CliInstallation findCliInstallation() throws AbortException {
		String name = StringUtils.isNotBlank(cliInstallation) ? cliInstallation : scaInstallation;
		for (Sec1CliInstallation inst : getMyDescriptor().getCliInstallations()) {
			if (inst.getName().equals(name)) {
				return inst;
			}
		}
		throw new AbortException(getErrorMessageInAnsi(
				"Sec1 CLI installation '" + name + "' not found. Check Manage Jenkins > Tools."));
	}

	private String resolveExecutableVersion(String executable) {
		try {
			ByteArrayOutputStream buf = new ByteArrayOutputStream();
			launcherForCli.launch().cmds(executable, "--version").stdout(buf).stderr(buf).quiet(true).join();
			String firstNonBlank = "";
			// Prefer the line that names the version - some CLIs print a
			// banner first.
			for (String line : buf.toString(StandardCharsets.UTF_8.name()).split("\r?\n")) {
				String trimmed = StringUtils.trim(line);
				if (StringUtils.isBlank(trimmed)) {
					continue;
				}
				if (StringUtils.containsIgnoreCase(trimmed, "version")
						|| StringUtils.containsIgnoreCase(trimmed, "sec1-cli")) {
					return trimmed;
				}
				if (StringUtils.isBlank(firstNonBlank)) {
					firstNonBlank = trimmed;
				}
			}
			return firstNonBlank;
		} catch (IOException | InterruptedException ex) {
			logger.info("Unable to determine CLI version for {}", executable);
			return "";
		}
	}

	private String deriveSubAssetType(String url) {
		String lower = StringUtils.lowerCase(StringUtils.defaultString(url));
		if (lower.contains("github")) {
			return "github";
		}
		if (lower.contains("gitlab")) {
			return "gitlab";
		}
		if (lower.contains("bitbucket")) {
			return "bitbucket";
		}
		if (lower.contains("dev.azure") || lower.contains("visualstudio")) {
			return "azure-scm";
		}
		return "archive";
	}

	private int applyScaThresholdChecks(int critical, int high, int medium, int low, TaskListener listener)
			throws AbortException {
		int result = 0;
		if (applyThreshold && threshold != null) {
			if (critical != 0 && threshold.getCriticalThreshold() != null
					&& NumberUtils.isDigits(threshold.getCriticalThreshold())
					&& critical >= Integer.parseInt(threshold.getCriticalThreshold())) {
				result = failBuildOnThresholdBreach("Critical Vulnerability Threshold breached. Found: " + critical
						+ ", Allowed: " + threshold.getCriticalThreshold(), listener, threshold);
			}
			if (high != 0 && threshold.getHighThreshold() != null && NumberUtils.isDigits(threshold.getHighThreshold())
					&& high >= Integer.parseInt(threshold.getHighThreshold())) {
				result = failBuildOnThresholdBreach("High Vulnerability Threshold breached. Found: " + high
						+ ", Allowed: " + threshold.getHighThreshold(), listener, threshold);
			}
			if (medium != 0 && threshold.getMediumThreshold() != null
					&& NumberUtils.isDigits(threshold.getMediumThreshold())
					&& medium >= Integer.parseInt(threshold.getMediumThreshold())) {
				result = failBuildOnThresholdBreach("Medium Vulnerability Threshold breached. Found: " + medium
						+ ", Allowed: " + threshold.getMediumThreshold(), listener, threshold);
			}
			if (low != 0 && threshold.getLowThreshold() != null && NumberUtils.isDigits(threshold.getLowThreshold())
					&& low >= Integer.parseInt(threshold.getLowThreshold())) {
				result = failBuildOnThresholdBreach("Low Vulnerability Threshold breached. Found: " + low
						+ ", Allowed: " + threshold.getLowThreshold(), listener, threshold);
			}
		}
		return result;
	}

	/*
	 * SBOM mode without a pre-generated file: run the Sec1 CLI (a Jenkins Tool,
	 * auto-downloaded per agent) which detects the ecosystem, generates a
	 * CycloneDX SBOM with the agent's own toolchain and registry credentials,
	 * and uploads it. The plugin reads the counts back from SEC1_RESULT_FILE
	 * and applies the configured thresholds itself.
	 */
	private int runScaSbomViaCli(StringBuilder fossInstanceUrl, TaskListener listener, String sec1ApiKey,
			StringBuilder scmUrl, StringBuilder appName, String branchName, String resolvedTag)
			throws AbortException, InterruptedException {

		if (launcherForCli == null) {
			throw new AbortException(getErrorMessageInAnsi(
					"SCA SBOM mode requires a node. Run this step on an agent."));
		}
		if (StringUtils.isBlank(cliInstallation) && StringUtils.isBlank(scaInstallation)) {
			throw new AbortException(getErrorMessageInAnsi(
					"CLI scan mode is enabled but no Sec1 CLI installation is selected. Configure one under "
							+ "Manage Jenkins > Tools and set cliInstallation (or provide a pre-generated "
							+ "SBOM via sbomFile)."));
		}

		String executable;
		try {
			hudson.model.Computer computer = workspaceForCli.toComputer();
			Node node = computer == null ? null : computer.getNode();
			if (node == null) {
				throw new AbortException(getErrorMessageInAnsi("Unable to resolve agent node for Sec1 CLI execution."));
			}
			Sec1CliInstallation resolved = findCliInstallation().forNode(node, listener).forEnvironment(envForCli);
			executable = resolved.getExecutable(launcherForCli);
		} catch (IOException ex) {
			throw new AbortException(getErrorMessageInAnsi(
					"Failed to resolve sec1-cli executable on agent: " + ex.getMessage()));
		}

		String cliVersion = resolveExecutableVersion(executable);

		listener.getLogger().println("-------------------- Sec1 SCA Scan Config --------------------");
		listener.getLogger().println("Mode                   SBOM (generated by Sec1 CLI on agent)");
		listener.getLogger().println("CLI Version            "
				+ (StringUtils.isBlank(cliVersion) ? "unknown" : cliVersion));
		listener.getLogger().println("SCM Url                " + scmUrl);
		listener.getLogger().println("App Name               " + appName);
		listener.getLogger().println("Tag                    " + resolvedTag);
		listener.getLogger().println("Threshold              " + (applyThreshold ? "Enabled" : "Disabled"));
		if (asyncScan) {
			printLogs(listener.getLogger(),
					"asyncScan is ignored in SBOM mode (the scan responds synchronously).", "r");
		}

		FilePath resultFile = workspaceForCli.child("sec1-sca-result.properties");
		ArgumentListBuilder args = new ArgumentListBuilder();
		args.add(executable);
		args.add("scan");
		args.add("--generate-sbom");
		args.add("-s").add("jenkins");
		if (StringUtils.isNotBlank(scmUrl.toString())) {
			args.add("--scmurl").add(scmUrl.toString());
		}
		args.add("--tag").add(resolvedTag);
		if (StringUtils.isNotBlank(branchName)) {
			args.add("--branch").add(getSanitizedBranchName(branchName));
		}

		EnvVars cliEnv = new EnvVars(envForCli == null ? new EnvVars() : envForCli);
		cliEnv.put("SEC1_API_KEY", sec1ApiKey);
		cliEnv.put("SEC1_INSTANCE_URL", fossInstanceUrl.toString());
		cliEnv.put("SEC1_RESULT_FILE", resultFile.getRemote());
		// The plugin evaluates the SCA policy itself below; an env var, so older CLIs ignore it.
		cliEnv.put("SEC1_SKIP_POLICY", "true");
		// Also an env var for the same reason: a CLI that predates it keeps its own naming.
		cliEnv.put("SEC1_APP_NAME", appName.toString());
		putTeamId(cliEnv);

		int exitCode;
		try {
			exitCode = launcherForCli.launch()
					.cmds(args)
					.envs(cliEnv)
					.pwd(workspaceForCli)
					.stdout(listener.getLogger())
					.stderr(listener.getLogger())
					.join();
		} catch (IOException ex) {
			throw new AbortException(getErrorMessageInAnsi("sec1-cli failed to start: " + ex.getMessage()));
		}

		int result = 0;
		try {
			if (exitCode != 0) {
				throw new AbortException(getErrorMessageInAnsi(
						"sec1-cli exited with code " + exitCode + ". Failing the build."));
			}
			if (!resultFile.exists()) {
				throw new AbortException(getErrorMessageInAnsi(
						"sec1-cli finished but produced no result file. Failing the build."));
			}
			java.util.Properties props = new java.util.Properties();
			try (InputStream in = resultFile.read()) {
				props.load(in);
			}
			int critical = NumberUtils.toInt(props.getProperty("critical"), 0);
			int high = NumberUtils.toInt(props.getProperty("high"), 0);
			int medium = NumberUtils.toInt(props.getProperty("medium"), 0);
			int low = NumberUtils.toInt(props.getProperty("low"), 0);
			archiveScaReport(fossInstanceUrl.toString(), reportIdFromUrl(props.getProperty("reportUrl")),
					sec1ApiKey, listener);

			result = applyScaThresholdChecks(critical, high, medium, low, listener);
			int policyResult = enforceScaPolicy(fossInstanceUrl.toString(), reportIdFromUrl(props.getProperty("reportUrl")),
					sec1ApiKey, listener);
			if (policyResult != 0) {
				result = policyResult;
			}
		} catch (AbortException ex) {
			printScaEndMessage(listener);
			throw ex;
		} catch (IOException ex) {
			printScaEndMessage(listener);
			throw new AbortException(getErrorMessageInAnsi("Unable to read sec1-cli result: " + ex.getMessage()));
		} finally {
			try {
				resultFile.delete();
			} catch (IOException | InterruptedException ignored) {
				// best effort cleanup
			}
		}

		printScaEndMessage(listener);
		return result;
	}

	private int failBuildOnThresholdBreach(String message, TaskListener listener, Threshold threshold)
			throws AbortException {
		if (StringUtils.isNotBlank(threshold.getStatusAction())) {
			if (StringUtils.equalsIgnoreCase(threshold.getStatusAction(), "fail")) {
				throw new AbortException(message + " Failing the build.");
			} else if (StringUtils.equalsIgnoreCase(threshold.getStatusAction(), "unstable")) {
				printLogs(listener.getLogger(), message, "r");
				return 2;
			} else {
				listener.getLogger().println(message);
			}
		} else {
			throw new AbortException(message + " Failing the build.");
		}
		return 0;
	}

	/** Why a scan submission was not accepted, for the build log. */
	static String triggerFailure(ScanTriggerResponse response, String scanUrl) {
		if (response == null) {
			return "could not reach the Sec1 API at " + scanUrl + ". Check SEC1_INSTANCE_URL and the network.";
		}
		String detail = StringUtils.abbreviate(StringUtils.normalizeSpace(StringUtils.defaultString(response.body)), 300);
		if (response.statusCode == 401 || response.statusCode == 403) {
			return "HTTP " + response.statusCode + ", the Sec1 API key was rejected. Check that the credential holds a"
					+ " current API key." + (detail.isEmpty() ? "" : " Response: " + detail);
		}
		return "HTTP " + response.statusCode + (detail.isEmpty() ? "." : ": " + detail);
	}

	/*
	 * The team a scan is filed under: the step's teamId, otherwise SEC1_TEAM_ID
	 * from the environment; null when neither is set, which files the scan
	 * under the API key owner's team. The value is sent as an HTTP header, so
	 * anything that is not an id is refused before a scan starts.
	 */
	static String resolveTeamId(String configured, String fromEnvironment) throws AbortException {
		String value = StringUtils.trimToNull(StringUtils.defaultIfBlank(configured, fromEnvironment));
		if (value == null) {
			return null;
		}
		if (!isTeamId(value)) {
			throw new AbortException("teamId is not a Sec1 team id. Copy the id of the team from Settings > Team in"
					+ " Sec1: letters, digits, dot, underscore and hyphen, up to 100 characters.");
		}
		return value;
	}

	static boolean isTeamId(String value) {
		return value != null && TEAM_ID_PATTERN.matcher(value).matches();
	}

	/*
	 * The server's reason when it refused to file a scan under the requested
	 * team (HTTP 403 with an "error" message); null for any other response.
	 */
	static String teamRefusal(String teamId, int statusCode, String body) {
		if (teamId == null || statusCode != 403 || StringUtils.isBlank(body)) {
			return null;
		}
		try {
			String error = StringUtils.normalizeSpace(new JSONObject(body).optString("error"));
			return StringUtils.isBlank(error) ? null : StringUtils.abbreviate(error, 300);
		} catch (RuntimeException notJson) {
			return null;
		}
	}

	private String submissionFailure(ScanTriggerResponse response, String scanUrl) {
		String refusal = response == null ? null : teamRefusal(teamIdForScan, response.statusCode, response.body);
		return refusal != null ? refusal + " Check the teamId setting." : triggerFailure(response, scanUrl);
	}

	private void addTeamHeader(HttpPost post) {
		if (teamIdForScan != null) {
			post.setHeader(TEAM_ID_HEADER, teamIdForScan);
		}
	}

	/* An environment variable, not an argument, so a CLI that predates it ignores it. */
	private void putTeamId(EnvVars cliEnv) {
		if (teamIdForScan != null) {
			cliEnv.put(TEAM_ID_ENV, teamIdForScan);
		}
	}

	static final class ScanTriggerResponse {
		final int statusCode;
		final String body;

		ScanTriggerResponse(int statusCode, String body) {
			this.statusCode = statusCode;
			this.body = body;
		}
	}

	/** How long a SAST report may be missing from the status check before the build fails. */
	static final long SAST_STATUS_NOT_FOUND_GRACE_MS = 5 * 60 * 1000L;
	/** How many failed status checks in a row (server errors, unreadable replies) fail the build. */
	static final int SAST_STATUS_MAX_CONSECUTIVE_ERRORS = 6;

	/**
	 * One SAST status check reply, read without assuming it is a JSON array:
	 * the server answers errors with an object ({"error":"Report not found"})
	 * or plain text (401 Unauthorized), and a gateway with an HTML page.
	 */
	static final class SastStatusReply {
		enum Kind {
			/** The report's status row: {@link #status} is set. */
			READY,
			/** The report is not stored yet (HTTP 404 or an empty list): ask again. */
			NOT_FOUND,
			/** A reply that may pass (server error, gateway page, unreadable body): ask again. */
			RETRY,
			/** A reply that will not change by asking again (key refused, bad request). */
			FATAL
		}

		final Kind kind;
		final JSONObject status;
		final String detail;

		private SastStatusReply(Kind kind, JSONObject status, String detail) {
			this.kind = kind;
			this.status = status;
			this.detail = detail;
		}

		static SastStatusReply read(int statusCode, String body) {
			String text = StringUtils.trimToEmpty(body);
			String detail = "HTTP " + statusCode
					+ (text.isEmpty() ? "" : ": " + StringUtils.abbreviate(StringUtils.normalizeSpace(text), 300));
			if (statusCode == 401 || statusCode == 403) {
				return new SastStatusReply(Kind.FATAL, null, detail
						+ ". The Sec1 API key was rejected; check that the credential holds a current API key.");
			}
			if (statusCode == 400) {
				return new SastStatusReply(Kind.FATAL, null, detail);
			}
			if (statusCode == 404) {
				return new SastStatusReply(Kind.NOT_FOUND, null, detail);
			}
			if (statusCode != 200 || !text.startsWith("[")) {
				return new SastStatusReply(Kind.RETRY, null, detail);
			}
			JSONArray rows;
			try {
				rows = new JSONArray(text);
			} catch (JSONException e) {
				return new SastStatusReply(Kind.RETRY, null, detail);
			}
			if (rows.length() == 0) {
				return new SastStatusReply(Kind.NOT_FOUND, null, detail);
			}
			JSONObject row = rows.optJSONObject(0);
			if (row == null) {
				return new SastStatusReply(Kind.RETRY, null, detail);
			}
			return new SastStatusReply(Kind.READY, row, detail);
		}
	}

	/**
	 * Tracks a SAST status polling loop: how long the report has been missing
	 * and how many checks in a row have failed, and decides when to give up.
	 */
	static final class SastStatusPoll {
		private final String reportId;
		private final String statusUrl;
		private final java.util.function.UnaryOperator<String> errorFormat;
		private long notFoundSince = -1;
		private int consecutiveErrors;
		private String lastNotice;

		SastStatusPoll(String reportId, String statusUrl, java.util.function.UnaryOperator<String> errorFormat) {
			this.reportId = reportId;
			this.statusUrl = statusUrl;
			this.errorFormat = errorFormat;
		}

		/**
		 * The status row of a READY reply, or null when the loop should ask
		 * again; prints a line when the kind of wait changes. Throws when the
		 * reply means the scan result will not arrive.
		 */
		JSONObject accept(SastStatusReply reply, long now, java.io.PrintStream log) throws AbortException {
			switch (reply.kind) {
			case READY:
				notFoundSince = -1;
				consecutiveErrors = 0;
				lastNotice = null;
				return reply.status;
			case NOT_FOUND:
				consecutiveErrors = 0;
				if (notFoundSince < 0) {
					notFoundSince = now;
				}
				if (now - notFoundSince > SAST_STATUS_NOT_FOUND_GRACE_MS) {
					throw new AbortException(errorFormat.apply("Sec1 SAST report " + reportId
							+ " was not found at " + statusUrl + " for "
							+ (SAST_STATUS_NOT_FOUND_GRACE_MS / 60000) + " minutes (" + reply.detail + ")."
							+ " Check that SEC1_INSTANCE_URL is the Sec1 server that received the report, and"
							+ " that the API key's user belongs to the team the scan was filed under."));
				}
				notice(log, "Sec1 SAST report " + reportId + " is not available yet; waiting.");
				return null;
			case RETRY:
				consecutiveErrors++;
				if (consecutiveErrors >= SAST_STATUS_MAX_CONSECUTIVE_ERRORS) {
					throw new AbortException(errorFormat.apply("Sec1 SAST status check failed "
							+ consecutiveErrors + " times in a row at " + statusUrl + "; last reply " + reply.detail
							+ "."));
				}
				log.println("Sec1 SAST status check did not succeed (" + reply.detail + "); retrying.");
				return null;
			default:
				throw new AbortException(errorFormat.apply("Sec1 SAST status check at " + statusUrl
						+ " was refused: " + reply.detail));
			}
		}

		private void notice(java.io.PrintStream log, String line) {
			if (!line.equals(lastNotice)) {
				log.println(line);
				lastNotice = line;
			}
		}
	}

	/** One status check for reportId through statusPost; see {@link SastStatusReply}. */
	private static SastStatusReply checkSastStatus(CloseableHttpClient client, HttpPost statusPost, String reportId) {
		JSONObject statusPayload = new JSONObject();
		JSONArray reportIdArray = new JSONArray();
		reportIdArray.put(reportId);
		statusPayload.put("reportId", reportIdArray);
		statusPost.setEntity(new StringEntity(statusPayload.toString(), StandardCharsets.UTF_8));
		try (CloseableHttpResponse statusResponse = client.execute(statusPost)) {
			String body = statusResponse.getEntity() != null
					? EntityUtils.toString(statusResponse.getEntity(), StandardCharsets.UTF_8)
					: "";
			return SastStatusReply.read(statusResponse.getStatusLine().getStatusCode(), body);
		} catch (IOException e) {
			return SastStatusReply.read(0, "could not reach the Sec1 API: " + e.getMessage());
		}
	}

	@Symbol({"sec1Security", "sec1ScaSastSecurity"})
	@Extension
	public static final class DescriptorImpl extends BuildStepDescriptor<Builder> {

		@CopyOnWrite
		private volatile Sec1SastInstallation[] sastInstallations = new Sec1SastInstallation[0];

		private volatile Sec1CliInstallation[] cliInstallations = new Sec1CliInstallation[0];

		public DescriptorImpl() {
			super(SecOneScannerPlugin.class);
			load();
		}

		@Override
		public boolean isApplicable(Class<? extends AbstractProject> aClass) {
			return true;
		}

		@Override
		public String getDisplayName() {
			return "Execute Sec1 Security Scan";
		}

		public Sec1SastInstallation[] getSastInstallations() {
			return sastInstallations == null ? new Sec1SastInstallation[0] : sastInstallations.clone();
		}

		public void setSastInstallations(Sec1SastInstallation... installations) {
			this.sastInstallations = installations == null ? new Sec1SastInstallation[0] : installations.clone();
			save();
		}

		public boolean hasSastInstallations() {
			return sastInstallations != null && sastInstallations.length > 0;
		}

		@POST
		public ListBoxModel doFillSastInstallationItems(@AncestorInPath Item item) {
			ListBoxModel items = new ListBoxModel();
			if (item == null ? !Jenkins.get().hasPermission(Jenkins.ADMINISTER)
					: !item.hasPermission(Item.CONFIGURE)) {
				return items;
			}
			for (Sec1SastInstallation inst : getSastInstallations()) {
				items.add(inst.getName(), inst.getName());
			}
			return items;
		}

		public Sec1CliInstallation[] getCliInstallations() {
			return cliInstallations == null ? new Sec1CliInstallation[0] : cliInstallations.clone();
		}

		public void setCliInstallations(Sec1CliInstallation... installations) {
			this.cliInstallations = installations == null ? new Sec1CliInstallation[0] : installations.clone();
			save();
		}

		public boolean hasCliInstallations() {
			return cliInstallations != null && cliInstallations.length > 0;
		}

		@POST
		public ListBoxModel doFillScaInstallationItems(@AncestorInPath Item item) {
			ListBoxModel items = new ListBoxModel();
			if (item == null ? !Jenkins.get().hasPermission(Jenkins.ADMINISTER)
					: !item.hasPermission(Item.CONFIGURE)) {
				return items;
			}
			for (Sec1CliInstallation inst : getCliInstallations()) {
				items.add(inst.getName(), inst.getName());
			}
			return items;
		}

		@POST
		public ListBoxModel doFillCliInstallationItems(@AncestorInPath Item item) {
			ListBoxModel items = new ListBoxModel();
			if (item == null ? !Jenkins.get().hasPermission(Jenkins.ADMINISTER)
					: !item.hasPermission(Item.CONFIGURE)) {
				return items;
			}
			for (Sec1CliInstallation inst : getCliInstallations()) {
				items.add(inst.getName(), inst.getName());
			}
			return items;
		}

		@POST
		public ListBoxModel doFillReportFormatItems(@AncestorInPath Item item) {
			ListBoxModel items = new ListBoxModel();
			if (item == null ? !Jenkins.get().hasPermission(Jenkins.ADMINISTER)
					: !item.hasPermission(Item.CONFIGURE)) {
				return items;
			}
			items.add("PDF (default)", REPORT_FORMAT_PDF);
			items.add("Excel (.xlsx)", REPORT_FORMAT_EXCEL);
			return items;
		}

		@POST
		public ListBoxModel doFillSastModeItems(@AncestorInPath Item item) {
			ListBoxModel items = new ListBoxModel();
			if (item == null ? !Jenkins.get().hasPermission(Jenkins.ADMINISTER)
					: !item.hasPermission(Item.CONFIGURE)) {
				return items;
			}
			items.add("API (default)", "api");
			items.add("CLI (run on agent)", "cli");
			return items;
		}

		@POST
		public ListBoxModel doFillScanModeItems(@AncestorInPath Item item) {
			ListBoxModel items = new ListBoxModel();
			if (item == null ? !Jenkins.get().hasPermission(Jenkins.ADMINISTER)
					: !item.hasPermission(Item.CONFIGURE)) {
				return items;
			}
			items.add("API (default) - scans run on the Sec1 server", "api");
			items.add("CLI - scans run on the agent (private SCM / registries)", "cli");
			return items;
		}

		@POST
		public FormValidation doCheckTeamId(@AncestorInPath Item item, @QueryParameter String value) {
			if (item == null ? !Jenkins.get().hasPermission(Jenkins.ADMINISTER)
					: !item.hasPermission(Item.CONFIGURE)) {
				return FormValidation.ok();
			}
			if (StringUtils.isBlank(value) || isTeamId(value.trim())) {
				return FormValidation.ok();
			}
			return FormValidation.error("Not a team id. Copy the id of the team from Settings > Team in Sec1.");
		}

		@POST
		public ListBoxModel doFillScaModeItems(@AncestorInPath Item item) {
			ListBoxModel items = new ListBoxModel();
			if (item == null ? !Jenkins.get().hasPermission(Jenkins.ADMINISTER)
					: !item.hasPermission(Item.CONFIGURE)) {
				return items;
			}
			items.add("API (default)", "api");
			items.add("SBOM upload (private registries)", "sbom");
			return items;
		}
	}

	private String getSubUrl(String scmUrl) throws MalformedURLException {
		URL apiUrl = new URL(scmUrl);

		int subUrlLocation = StringUtils.indexOf(scmUrl, apiUrl.getHost()) + apiUrl.getHost().length() + 1;
		if (apiUrl.getPort() != -1) {
			subUrlLocation = StringUtils.indexOf(scmUrl, apiUrl.getHost()) + apiUrl.getHost().length()
					+ String.valueOf(apiUrl.getPort()).length() + 1;
		}
		return StringUtils.substring(scmUrl, subUrlLocation);
	}

	/*
	 * Name the scan is reported under: the configured appName when set,
	 * otherwise the repository name, followed by the scanned sub-directory when
	 * the step runs below the checkout root.
	 */
	static String resolveAppName(String configuredAppName, String repoAppName, String scanSubPath) {
		if (StringUtils.isNotBlank(configuredAppName)) {
			return configuredAppName.trim();
		}
		if (StringUtils.isBlank(scanSubPath)) {
			return repoAppName;
		}
		return StringUtils.removeEnd(StringUtils.removeEnd(repoAppName, "/"), ".git") + "/" + scanSubPath;
	}

	/*
	 * Path of dir relative to root with forward slashes; null when dir is the
	 * root itself or is not below it.
	 */
	static String relativeSubPath(String root, String dir) {
		if (StringUtils.isBlank(root) || StringUtils.isBlank(dir)) {
			return null;
		}
		String normalizedRoot = StringUtils.stripEnd(root.replace('\\', '/'), "/");
		String normalizedDir = StringUtils.stripEnd(dir.replace('\\', '/'), "/");
		if (!normalizedDir.startsWith(normalizedRoot + "/")) {
			return null;
		}
		return normalizedDir.substring(normalizedRoot.length() + 1);
	}

	/*
	 * Directory the step runs in, relative to the checkout root (the nearest
	 * parent holding .git, searched up to the job workspace). Null when the
	 * step runs at the checkout root or no checkout is found.
	 */
	private String resolveScanSubPath() {
		return resolveScanSubPath(workspaceForCli, envForCli == null ? null : envForCli.get("WORKSPACE"));
	}

	static String resolveScanSubPath(FilePath workspace, String jobRoot) {
		if (workspace == null) {
			return null;
		}
		try {
			FilePath dir = workspace;
			for (int depth = 0; dir != null && depth < 10; depth++) {
				if (dir.child(".git").exists()) {
					return relativeSubPath(dir.getRemote(), workspace.getRemote());
				}
				if (jobRoot == null || !dir.getRemote().startsWith(jobRoot) || dir.getRemote().equals(jobRoot)) {
					break;
				}
				dir = dir.getParent();
			}
		} catch (IOException ex) {
			logger.debug("Unable to locate the checkout root from the workspace", ex);
		} catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
		}
		return null;
	}

	private String getGitWorkingDirectory(EnvVars env, TaskListener listener) {
		return env.get("WORKSPACE");
	}

	private ScanTriggerResponse triggerScaScan(String apiUrl, String inputParamsMap, String sec1ApiKey) {
		try (CloseableHttpClient client = objectFactory.createHttpClient(new URI(apiUrl))) {
			HttpPost httpPost = objectFactory.createHttpPost(apiUrl);
			httpPost.setHeader("Content-Type", "application/json");
			httpPost.setHeader("Accept", "application/json");
			httpPost.setHeader(API_KEY_HEADER, sec1ApiKey);
			addTeamHeader(httpPost);
			httpPost.setEntity(new StringEntity(inputParamsMap, StandardCharsets.UTF_8));

			try (CloseableHttpResponse response = client.execute(httpPost)) {
				int status = response.getStatusLine().getStatusCode();
				String body = response.getEntity() != null
						? EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8)
						: null;
				return new ScanTriggerResponse(status, body);
			}
		} catch (IOException e) {
			logger.error("Issue while connecting to api.", e);
		} catch (URISyntaxException e) {
			logger.error("Check configured Sec1 API url => {}", apiUrl, e);
		}
		return null;
	}

	public String getGitUrl(String repositoryPath) throws IOException {
		if (StringUtils.isBlank(repositoryPath)) {
			return null;
		}
		Path gitConfigPath = Path.of(repositoryPath, objectFactory.getGitFolderConfigPath());
		if (!Files.exists(gitConfigPath)) {
			return null;
		}
		return parseRemoteOriginUrl(Files.readString(gitConfigPath, StandardCharsets.UTF_8));
	}

	String parseRemoteOriginUrl(String gitConfig) {
		if (StringUtils.isBlank(gitConfig)) {
			return null;
		}
		boolean inRemoteSection = false;
		for (String line : gitConfig.split("\\R")) {
			String trimmed = line.trim();
			if (trimmed.equals("[remote \"origin\"]")) {
				inRemoteSection = true;
				continue;
			}
			if (inRemoteSection && trimmed.startsWith("[")) {
				break;
			}
			if (inRemoteSection && trimmed.startsWith("url")) {
				String[] parts = trimmed.split("=", 2);
				if (parts.length == 2 && StringUtils.isNotBlank(parts[1])) {
					return removeCredentialsFromGitUrl(parts[1].trim());
				}
			}
		}
		return null;
	}

	/*
	 * Reads a file under .git through the step's workspace FilePath, so it works
	 * on remote agents and inside dir() blocks (where the checkout is not at
	 * $WORKSPACE). Walks up toward the job workspace root, like git itself,
	 * when the step runs in a subdirectory of the checkout.
	 */
	private String readGitMetadata(String relativePath) {
		if (workspaceForCli == null) {
			return null;
		}
		String jobRoot = envForCli == null ? null : envForCli.get("WORKSPACE");
		try {
			FilePath dir = workspaceForCli;
			for (int depth = 0; dir != null && depth < 10; depth++) {
				FilePath candidate = dir.child(relativePath);
				if (candidate.exists()) {
					return candidate.readToString();
				}
				if (jobRoot == null || !dir.getRemote().startsWith(jobRoot) || dir.getRemote().equals(jobRoot)) {
					break;
				}
				dir = dir.getParent();
			}
		} catch (IOException ex) {
			logger.debug("Unable to read {} from workspace", relativePath, ex);
		} catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
		}
		return null;
	}

	public String getGitFolderConfigPath() {
		return ".git" + File.separator + "config";
	}

	private String removeCredentialsFromGitUrl(String rawUrl) {
		try {
			URI uri = new URI(rawUrl);
			String userInfo = uri.getUserInfo();

			if (userInfo != null) {
				return rawUrl.replace(userInfo + "@", "");
			}
		} catch (URISyntaxException e) {
			e.printStackTrace();
		}

		return rawUrl;
	}

	private boolean isAnsiColorPluginInstalled(Job<?, ?> job) {
		Plugin plugin = Jenkins.get().getPlugin("ansicolor");
		if (plugin != null && plugin.getWrapper().isEnabled()) {
			XmlFile config = job.getConfigFile();
			try {
				String configString = config.asString();
				if (StringUtils.isNotBlank(configString)
						&& StringUtils.contains(configString, "hudson.plugins.ansicolor.AnsiColorBuildWrapper")) {
					return true;
				}
			} catch (Exception ex) {
				return false;
			}
		}
		return false;
	}
}