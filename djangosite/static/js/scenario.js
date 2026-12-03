// Test results only change while tests are running. Otherwise, only check whether e.g. the next scenario was unlocked.
const pendingStatusCheckInterval = 1000;
const idleStatusCheckInterval = 60000;

var lastRule = $('#rule').val();
var submitted = false;
var checkingStatus = false;
var recheckStatus = false;
var pendingResults = false;
var statusCheckTimeout = null;
var lastStatusHash = null;
var lastRequestId = 0;
var lastFeedbackId = 0;
var lastSubmissionNull = false;

var tooltipTriggerList = document.querySelectorAll('[data-bs-toggle="tooltip"]')
var tooltips = [...tooltipTriggerList].map(tooltipTriggerEl => new bootstrap.Tooltip(tooltipTriggerEl))

var toastLiveCheck = document.getElementById('liveToastCheck')
var toastLiveSubmit = document.getElementById('liveToastSubmit')
var toastLiveCheckAnalyzed = document.getElementById('liveToastCheckAnalyzed')
var toastLiveSubmitAnalyzed = document.getElementById('liveToastSubmitAnalyzed')
var toastLiveRejected = document.getElementById('liveToastRejected')

var nextScenarioAvailable = null;
var toastLiveNextScenario = document.getElementById('liveToastNextScenario')
var toastLiveTestsUpdated = document.getElementById('liveToastTestsUpdated')

// Escape untrusted text (e.g. Suricata output that echoes the submitted rule) before inserting it as HTML.
function escapeHtml(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Bootstrap colors and icons for the severities reported by suricata-check.
const issueSeverities = {
  critical: { color: 'danger', icon: 'bi-x-octagon-fill' },
  error: { color: 'danger', icon: 'bi-x-octagon-fill' },
  warning: { color: 'warning', icon: 'bi-exclamation-triangle-fill' },
  info: { color: 'info', icon: 'bi-info-circle-fill' },
};

// Build the card listing the issues found by suricata-check, which the server sorts from most to least severe.
// `issues` is null when the rule could not be analyzed.
function issuesCard(issues) {
  var color = 'success';
  var title = 'suricata-check issues';
  var content = '<p class="card-text">No issues found.</p>';

  if (issues == null) {
    color = 'info';
    content = '<p class="card-text">The rule could not be analyzed. Fix its syntax first.</p>';
  } else if (issues.length > 0) {
    color = (issueSeverities[issues[0].severity] || issueSeverities.info).color;
    title += ' (' + issues.length + ')';
    // Only mention line numbers when there are several rules to tell apart.
    var multipleRules = new Set(issues.map(issue => issue.line)).size > 1;
    content = issues.map(issue => {
      var severity = issueSeverities[issue.severity] || issueSeverities.info;
      return '<div class="border-start border-3 border-' + severity.color + ' ps-2 mb-2">'
        + '<div class="text-' + severity.color + '"><i class="bi ' + severity.icon + ' me-1"></i><strong>' + escapeHtml(issue.code) + '</strong> ' + escapeHtml(issue.severity)
        + (multipleRules ? ' (line ' + escapeHtml(issue.line) + ')' : '') + '</div>'
        + '<div style="white-space: pre-line">' + escapeHtml(issue.message) + '</div></div>';
    }).join('');
  }

  return '<div id="suricata-check" class="card border-' + color + ' bg-transparent m-1"><div class="card-header text-' + color + ' lead">' + title + '</div><div class="card-body overflow-auto" style="max-height: 400px">' + content + '</div></div>';
}

function manageButton(e) {
  rule = $('#rule').val();

  if ((rule == lastRule) && (submitted == true)) {
    $('#check').prop('disabled', true);
    $('#submit').prop('disabled', true);
  } else if ((rule == lastRule) && (submitted == false)) {
    $('#check').prop('disabled', true);
    $('#submit').prop('disabled', false);
  } else {
    $('#check').prop('disabled', false);
    $('#submit').prop('disabled', false);
  }
}

function submitScenario(e) {
  buttonElement = e.target;

  // Keep these per request: the rule can be edited or submitted while a check is still running.
  const rule = $('#rule').val();
  const isSubmission = buttonElement.id == "submit";
  const requestId = ++lastRequestId;
  const previousRule = lastRule;
  const previousSubmitted = submitted;

  submitted = isSubmission;
  lastRule = rule;
  manageButton(e);

  csrfmiddlewaretoken = $('#form').find("[name='csrfmiddlewaretoken']").val();

  action = $('#' + buttonElement.id).attr("action");
  var body = {
    rule: rule,
    check_only: !isSubmission,
    csrfmiddlewaretoken: csrfmiddlewaretoken,
  };

  if (isSubmission) {
    var toast = bootstrap.Toast.getOrCreateInstance(toastLiveSubmit);
  } else {
    var toast = bootstrap.Toast.getOrCreateInstance(toastLiveCheck);
  }
  toast.show();

  $.post($('#form').prop("action"), body, (data, status) => {
    toast.hide();

    if (isSubmission) {
      $('#submitted-rule').val(rule);
      if (data.formatted == null) {
        $('#formatted-submitted-rule').html("<p>Submitted rule contained invalid syntax.</p>");
      } else {
        $('#formatted-submitted-rule').html(data.formatted);
      }
      if ($('#submitted-rule-div').hasClass('invisible')) {
        $('#submitted-rule-div').removeClass('invisible');
      }

      // Show the tests of this submission as running, and keep checking until they are done.
      checkStatus();
    }

    // Do not overwrite the feedback on a more recent check or submission. Rejected ones have no feedback.
    if (requestId < lastFeedbackId) {
      return
    }
    lastFeedbackId = requestId;

    if (data.formatted == null) {
      $('#formatted-rule').html("<p>Submitted rule contained invalid syntax.</p>");
    } else {
      $('#formatted-rule').html(data.formatted);
    }
    if ($('#formatted-rule-div').hasClass('invisible')) {
      $('#formatted-rule-div').removeClass('invisible');
    }

    $('#messages').html("");

    var date = new Date(data.submitted_at);

    if (data.has_errors == true) {
      $('#messages').append('<div class="card border-danger bg-transparent m-1"><div class="card-header text-danger lead">Feedback</div><div class="card-body"><p class="card-text">Submitted signature could not be parsed by Suricata. Check output for more details. (' + date.toLocaleTimeString() + ')</p></div></div>');
    } else {
      $('#messages').append('<div class="card border-success bg-transparent m-1"><div class="card-header text-success lead">Feedback</div><div class="card-body"><p class="card-text">Signature submitted and parsed successfully. (' + date.toLocaleTimeString() + ')</p></div></div>');
    }

    var suricataOutput = "";
    data.output.split("\n").forEach(line => {
      suricataOutput += '<p class="m-0">' + escapeHtml(line) + '</p>';
    });

    $('#messages').append('<div class="card border-info bg-transparent m-1"><div class="card-header text-info lead">Suricata output</div><div class="card-body overflow-auto text-nowrap"><p class="card-text">' + suricataOutput + '</p></div></div>');
    $('#messages').append(issuesCard(data.issues));

    if (isSubmission) {
      bootstrap.Toast.getOrCreateInstance(toastLiveSubmitAnalyzed).show();
    } else {
      bootstrap.Toast.getOrCreateInstance(toastLiveCheckAnalyzed).show();
    }
  }).fail((jqXHR) => {
    toast.hide();

    // Rejections (e.g. submitting too quickly) explain themselves, other errors return an HTML page.
    // Shown as a toast, so that the feedback on the previous check or submission stays in place.
    var message = [400, 429].includes(jqXHR.status) ? jqXHR.responseText : 'Something went wrong. Please try again.';
    $('#rejected-title').text('Rule was not ' + (isSubmission ? 'submitted' : 'checked'));
    $('#rejected-message').text(message);
    bootstrap.Toast.getOrCreateInstance(toastLiveRejected).show();

    if (requestId != lastRequestId) {
      return
    }

    // Nothing was saved, so allow the same rule to be checked or submitted again.
    lastRule = previousRule;
    submitted = previousSubmitted;
    manageButton();
  });
}

function scheduleStatusCheck() {
  clearTimeout(statusCheckTimeout);
  statusCheckTimeout = setTimeout(checkStatus, pendingResults ? pendingStatusCheckInterval : idleStatusCheckInterval);
}

function checkStatus() {
  if (checkingStatus == true) {
    // The running check may have started before the latest submission was saved.
    recheckStatus = true;
    return
  }
  checkingStatus = true;

  $.get($('#status').attr('action'))
    .done(function (data, status) {
      statusHash = JSON.stringify(data);
      if ((lastStatusHash != null) & (statusHash == lastStatusHash)) {
        return
      }

      $('#status').html("");
      if (data.submission == null) {
        lastSubmissionNull = true;
      } else {
        lastSubmissionNull = false;
      }

      pendingResults = false;

      data.tests.forEach(test => {
        result = null;
        // Go over the results to see if a corresponding result exists
        if (data.results != null) {
          data.results.forEach(r => {
            if (test.id == r.test) {
              result = r;
            }
          });
        }

        if ((lastSubmissionNull == true) & (result == null)) {
          testResultMsg = "No submission was found, submit something to see test results.";
          $('#status').append('<span class="d-inline-flex p-2"><div class="text-bg-info p-1" data-bs-toggle="tooltip" data-bs-placement="top" title="' + testResultMsg + '"><i class="bi bi-question" role="status"></i><em class="text-white">' + escapeHtml(test.title) + '</em></div></span>')
        } else if ((lastSubmissionNull == false) & (result == null)) {
          pendingResults = true;
          testResultMsg = "Tests are currently running. Results will appear automatically once completed.";
          $('#status').append('<span class="d-inline-flex p-2"><div class="text-bg-info p-1" data-bs-toggle="tooltip" data-bs-placement="top" title="' + testResultMsg + '"><div class="spinner-border spinner-border-sm" role="status"></div><em class="text-white">' + escapeHtml(test.title) + '</em></div></span>')
        } else if (result.status == "Failure") {
          if (test.expected) {
            testResultMsg = "This test was failed since the rule raised zero alerts, whereas one is expected.";
          } else {
            testResultMsg = "This test was failed since the rule raised alerts whereas zero alerts are expected.";
          }
          $('#status').append('<span class="d-inline-flex p-2"><div class="text-bg-danger p-1" data-bs-toggle="tooltip" data-bs-placement="top" title="' + testResultMsg + '"><i class="bi bi-x-lg" role="status"></i><a class="link-underline-opacity-0" href="' + window.location.pathname + '/test/' + test.id + '"><em class="text-white">' + escapeHtml(test.title) + '</em></a></div></span>')
        } else if (result.status == "Warning") {
          testResultMsg = "This test was passed with a warning since the rule raised more than one alert, whereas only one alert is expected.";
          $('#status').append('<span class="d-inline-flex p-2"><div class="text-bg-warning p-1" data-bs-toggle="tooltip" data-bs-placement="top" title="' + testResultMsg + '"><i class="bi bi-x" role="status"></i><a class="link-underline-opacity-0" href="' + window.location.pathname + '/test/' + test.id + '"><em class="text-white">' + escapeHtml(test.title) + '</em></a></div></span>')
        } else if (result.status == "Success") {
          if (test.expected) {
            testResultMsg = "This test was passed successfully since the rule raised exactly one alert as expected.";
          } else {
            testResultMsg = "This test was passed successfully since the rule raised zero alerts as expected.";
          }
          $('#status').append('<span class="d-inline-flex p-2"><div class="text-bg-success p-1" data-bs-toggle="tooltip" data-bs-placement="top" title="' + testResultMsg + '"><i class="bi bi-check" role="status"></i><a class="link-underline-opacity-0" href="' + window.location.pathname + '/test/' + test.id + '"><em class="text-white">' + escapeHtml(test.title) + '</em></a></div></span>')
        } else if (result.status == "Error") {
          testResultMsg = "This test could not be graded, because Suricata timed out or crashed while running your rule. It yields no points.";
          $('#status').append('<span class="d-inline-flex p-2"><div class="text-bg-secondary p-1" data-bs-toggle="tooltip" data-bs-placement="top" title="' + testResultMsg + '"><i class="bi bi-exclamation-triangle" role="status"></i><a class="link-underline-opacity-0" href="' + window.location.pathname + '/test/' + test.id + '"><em class="text-white">' + escapeHtml(test.title) + '</em></a></div></span>')
        }
      });

      // Remove stale tooltips
      tooltips.forEach(tooltip => {
        tooltip.hide();
      });
      // Activate newly added tooltips
      tooltipTriggerList = document.querySelectorAll('[data-bs-toggle="tooltip"]')
      tooltips = [...tooltipTriggerList].map(tooltipTriggerEl => new bootstrap.Tooltip(tooltipTriggerEl))

      $('#scenario-navigation').html("");
      if (data.previous_scenario) {
        $('#scenario-navigation').append('<div class="col-12 col-sm-6"><div class="row justify-content-center"><a href="/scenario/' + data.previous_scenario.id + '" class="m-2 btn btn-primary text-white d-inline-flex w-auto" role="button"><i class="mx-2 bi bi-arrow-bar-left"></i>Previous scenario</a></div></div>')
      }
      if (data.next_scenario_unlocked == true && data.next_scenario) {
        if (nextScenarioAvailable == false) {
          bootstrap.Toast.getOrCreateInstance(toastLiveNextScenario).show();
        }
        nextScenarioAvailable = true;
        $('#scenario-navigation').append('<div class="col-12 col-sm-6"><div class="row justify-content-center"><a href="/scenario/' + data.next_scenario.id + '" class="m-2 btn btn-primary text-white d-inline-flex w-auto" role="button">Next scenario<i class="mx-2 bi bi-arrow-bar-right"></i></a></div></div>')
      } else {
        nextScenarioAvailable = false;
      }
    
      if (lastStatusHash != null) {
        bootstrap.Toast.getOrCreateInstance(toastLiveTestsUpdated).show();
      }
      lastStatusHash = statusHash;
    })
    .always(function () {
      checkingStatus = false;
      if (recheckStatus) {
        recheckStatus = false;
        checkStatus();
      } else {
        scheduleStatusCheck();
      }
    });
}

if ($('#rule').val() == $('#submitted-rule').val()) {
  submitted = true;
}
manageButton();

checkStatus();