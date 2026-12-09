<?php
use Drupal\Core\Render\Markup;
use Symfony\Component\HttpFoundation\RedirectResponse;
class Bad {
  public function xss($request) {
    $q = $request->query->get('q');
    return ['#markup' => '<p>' . $q . '</p>'];                 // ruleid: xss-untrusted-to-markup, raw-html-key-with-variable
  }
  public function xss2($request) {
    return Markup::create($request->request->get('html'));   // ruleid: xss-untrusted-to-markup
  }
  public function stored($node) {
    $build['#markup'] = '<h2>' . $node->label() . '</h2>';   // ruleid: xss-stored-field-to-markup
    return $build;
  }
  public function sqli($request, $db) {
    $sort = $request->query->get('sort');
    return $db->query("SELECT nid FROM {node_field_data} ORDER BY $sort")->fetchAll(); // ruleid: sqli-untrusted-in-query-string
  }
  public function order($request, $q) {
    $q->orderBy($request->query->get('order'));               // ruleid: sqli-untrusted-in-query-string
  }
  public function redirect($request) {
    return new RedirectResponse($request->query->get('to'));  // ruleid: open-redirect-untrusted
  }
  public function ssrf($request, $httpClient) {
    $url = $request->query->get('url');
    return $httpClient->get($url);                            // ruleid: ssrf-untrusted-url, http-client-url-variable
  }
  public function tvar($msg) { return t($msg); }             // ruleid: t-with-variable-string
  public function load($request, $storage) {
    $node = $storage->load($request->query->get('nid'));      // ruleid: entity-load-from-request-without-access
    return $node->label();
  }
  public function deser($v) { return unserialize($v); }       // ruleid: unserialize-without-allowed-classes
}
