<?php
declare(strict_types=1);
namespace Wolflex\Setup;

// V10 installer module. Requires PHP 8.2+. No data or secrets returned in results.
function result(string $label, bool $ok, string $detail = '', bool $required = true): array {
    return ['label'=>$label,'ok'=>$ok,'detail'=>$detail,'required'=>$required];
}
function check(string $label, callable $fn, string $failure, bool $required = true): array {
    try { return result($label, $fn() === true, '', $required); }
    catch (\Throwable $e) { return result($label,false,$failure,$required); }
}
function canonical(string $path): string {
    $p=realpath($path); if ($p===false || !is_dir($p)) throw new \RuntimeException('Directory unavailable');
    return rtrim($p,DIRECTORY_SEPARATOR);
}
function inside(string $path,string $root): bool { return $path===$root || str_starts_with($path,$root.DIRECTORY_SEPARATOR); }
function privateDirectory(string $path, array $publicRoots): string {
    if ($path==='' || $path[0] !== '/' || is_link($path)) throw new \RuntimeException('Private path required');
    $p=canonical($path); if ($p==='' || !is_writable($p) || !$publicRoots) throw new \RuntimeException('Private directory unavailable');
    foreach ($publicRoots as $root) { $r=canonical($root); if (inside($p,$r) || inside($r,$p)) throw new \RuntimeException('Overlapping public directory'); }
    if ((fileperms($p)&0077)!==0) throw new \RuntimeException('Require directory mode 0700');
    return $p;
}
function runtimeChecks(): array {
    $r=[result('PHP 8.2+',version_compare(PHP_VERSION,'8.2.0','>='),'PHP '.PHP_VERSION)];
    foreach (['PDO','pdo_mysql','sodium','mbstring','gd','dom','xml','fileinfo','zlib','session','ctype','json','iconv'] as $ext) {
        $r[]=result('PHP extension: '.$ext,extension_loaded($ext),'تفعيل المكتبة من لوحة الاستضافة عند غيابها');
    }
    $r[]=result('PDO MySQL driver',class_exists('PDO') && in_array('mysql',\PDO::getAvailableDrivers(),true));
    $r[]=check('Password hashing',function(){ $s=bin2hex(random_bytes(24)); return password_verify($s,password_hash($s,PASSWORD_DEFAULT)); },'فشل اختبار تجزئة كلمة المرور');
    $r[]=check('Authenticated encryption (Sodium)',function(){ $k=random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES); $n=random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES); $s=random_bytes(32); $c=sodium_crypto_secretbox($s,$n,$k); $bad=$c; $bad[0]=chr(ord($bad[0])^1); return sodium_crypto_secretbox_open($c,$n,$k)===$s && sodium_crypto_secretbox_open($bad,$n,$k)===false; },'التشفير غير متاح');
    $r[]=check('TOTP primitive (RFC 6238)',function(){ $h=hash_hmac('sha1',pack('N2',0,1),'12345678901234567890',true); $o=ord($h[19])&15; return sprintf('%08d',(unpack('N',substr($h,$o,4))[1]&0x7fffffff)%100000000)==='94287082'; },'فشل اختبار التحقق الثنائي');
    $r[]=result('OpenSSL',extension_loaded('openssl'),'مكتبة إضافية موصى بها',false);
    foreach (['memory_limit','max_execution_time','post_max_size'] as $key) $r[]=result($key,true,(string)ini_get($key),false);
    return $r;
}
function storageCheck(string $privateDir,array $roots): array {
    return check('Private persistent storage',function()use($privateDir,$roots){
        $dir=privateDirectory($privateDir,$roots); $f=$dir.'/probe-'.bin2hex(random_bytes(16)); $v=random_bytes(32);
        $h=fopen($f,'xb'); if (!$h) return false;
        try { if (!chmod($f,0600) || fwrite($h,$v)!==strlen($v)) return false; fflush($h); fclose($h); $h=null; return file_get_contents($f)===$v && (fileperms($f)&0077)===0; }
        finally { if (is_resource($h)) fclose($h); if(is_file($f)) unlink($f); }
    },'المجلد يجب أن يكون خارج جميع مسارات الويب، دائماً، وبصلاحية 0700 وقابلاً للكتابة.');
}
function databaseCheck(array $d): array {
    return check('MySQL / MariaDB connection, InnoDB, UTF-8 and rollback',function()use($d){
        $host=$d['host']??''; $db=$d['database']??''; $user=$d['user']??''; $pass=$d['password']??''; $port=$d['port']??'3306';
        // This edition assumes a local cPanel database, not a remote public endpoint.
        if(!in_array($host,['localhost','127.0.0.1'],true) || !preg_match('/\A[A-Za-z0-9_]{1,64}\z/',$db) || !preg_match('/\A[A-Za-z0-9_.-]{1,80}\z/',$user) || !ctype_digit($port) || (int)$port<1 || (int)$port>65535 || strlen($pass)>1024) return false;
        $pdo=new \PDO('mysql:host='.$host.';port='.$port.';dbname='.$db.';charset=utf8mb4',$user,$pass,[\PDO::ATTR_ERRMODE=>\PDO::ERRMODE_EXCEPTION,\PDO::ATTR_EMULATE_PREPARES=>false,\PDO::ATTR_TIMEOUT=>5]);
        $t='wlx_probe_'.bin2hex(random_bytes(12)); $created=false; $ok=false;
        try {
            $pdo->exec("CREATE TABLE `$t` (id INT PRIMARY KEY, sample VARCHAR(255) NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"); $created=true;
            $pdo->beginTransaction(); $s=$pdo->prepare("INSERT INTO `$t` VALUES (1,?)"); $value='اختبار وولفليكس – UTF-8 ✅'; $s->execute([$value]);
            $ok=$pdo->query("SELECT sample FROM `$t` WHERE id=1")->fetchColumn()===$value;
            $pdo->rollBack(); $ok=$ok && (int)$pdo->query("SELECT COUNT(*) FROM `$t`")->fetchColumn()===0;
        } finally { if($pdo->inTransaction())$pdo->rollBack(); if($created)$pdo->exec("DROP TABLE `$t`"); }
        return $ok;
    },'تحقق من إنشاء قاعدة بيانات مخصصة ومنح مستخدمها صلاحيات الإنشاء والقراءة والكتابة والحذف. لا تُعرض تفاصيل الاتصال أو كلمة المرور.');
}
function pdfCheck(string $autoload,string $privateDir,array $roots): array {
    return check('Server-side Arabic PDF (mPDF)',function()use($autoload,$privateDir,$roots){
        $dir=privateDirectory($privateDir,$roots); if (!is_file($autoload)) return false;
        require_once $autoload; if(!class_exists('Mpdf\\Mpdf'))return false;
        $tmp=$dir.'/mpdf'; if(!is_dir($tmp) && !mkdir($tmp,0700))return false;
        $tmp=privateDirectory($tmp,$roots); if(!inside($tmp,$dir))return false;
        $pdf=new \Mpdf\Mpdf(['mode'=>'utf-8','format'=>'A4','tempDir'=>$tmp,'default_font'=>'dejavusans']);
        $pdf->SetDirectionality('rtl'); $pdf->WriteHTML('<div dir="rtl" lang="ar">عرض سعر تجريبي – وولفليكس ١٢٣</div>');
        $bytes=$pdf->Output('', 'S'); return is_string($bytes) && str_starts_with($bytes,'%PDF-') && strlen($bytes)>1000;
    },'يلزم تضمين مكتبة mPDF المتوافقة وخط عربي في حزمة التطبيق النهائية. نجاح توليد الملف لا يغني عن المراجعة البصرية للعربية.');
}
function ready(array $results): bool { foreach($results as $r) if($r['required'] && !$r['ok'])return false; return true; }
