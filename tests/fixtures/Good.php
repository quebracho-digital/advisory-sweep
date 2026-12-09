<?php
use Drupal\Component\Utility\Html;
class Good {
  public function xss($request) {
    $q = $request->query->get('q');
    return ['#markup' => '<p>' . Html::escape($q) . '</p>'];
  }
  public function t2($request) { return ['#markup' => $this->t('Hi @n', ['@n' => $request->query->get('n')])]; }
  public function sqli($request, $db) {
    return $db->query('SELECT nid FROM {node} WHERE nid = :n', [':n' => $request->query->get('n')]);
  }
  public function load($request, $storage) {
    $node = $storage->load($request->query->get('nid'));
    if (!$node->access('view')) { return []; }
    return $node->label();
  }
  public function deser($v) { return unserialize($v, ['allowed_classes' => FALSE]); }
}
