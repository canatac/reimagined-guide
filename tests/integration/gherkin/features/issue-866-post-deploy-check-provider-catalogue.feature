Feature: Post-deploy check provider catalogue
  As a system administrator
  I want the provider catalogue endpoint to return a successful response
  So that the post-deploy check passes on production

  @AC1
  Scenario: Post-deploy check "provider catalogue" passes on production
    Given the production environment is deployed
    When a GET request is made to "/api/external-accounts/oauth2/providers"
    Then the response status code should be 200
