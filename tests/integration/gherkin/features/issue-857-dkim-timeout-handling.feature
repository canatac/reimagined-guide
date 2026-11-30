Feature: DKIM timeout handling and retry logic
  As the email API
  I want to handle DKIM service timeouts correctly
  So that errors are accurate and duplicate sends are prevented

  @AC1
  Scenario: Timeout error is reported as timeout not unreachable
    Given the DKIM service is reachable but slow to respond
    When the email API calls /generate-dkim and the response times out
    Then the error message should be "timeout" not "unreachable"

  @AC2
  Scenario: No retry after timeout on /generate-dkim
    Given the DKIM service times out on /generate-dkim
    When the email API receives a timeout error
    Then the API should not retry the same message
    And the API should return a 503 error

  @AC2
  Scenario: Retry allowed after connection refused on /generate-dkim
    Given the DKIM service refuses the connection on /generate-dkim
    When the email API receives a connection refused error
    Then the API should retry up to 3 times

  @AC3
  Scenario: Timeout duration is consistent with delivery budget
    Given the SMTP client requires up to 12 seconds for DNS resolution and port scanning
    When the email API sets the DKIM call timeout
    Then the timeout should be at least 12 seconds to accommodate the delivery budget