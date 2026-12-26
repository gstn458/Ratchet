<p>It's md5('html')</p>
<?php
$xml = '<?xml version="1.0"?>';
$a = md5($xml);                                             // expect: MD5
$text = <<<'XML'
    <a>It's md5('text')</a>
    XML;
$b = sha1($text);                                           // expect: SHA-1
$more = <<<HTML
<p title="unclosed>?></p>
HTML . 'x';
$c = md5($more);                                            // expect: MD5
$bits = 1 << 4;
// a comment that ends the block ?>
<p>Don't sha1('html')</p>
<?= md5($d) /* ?> */ // expect: MD5
?>
<p>sha1($e)</p>
<?php $f = md5($g);                                         // expect: MD5
