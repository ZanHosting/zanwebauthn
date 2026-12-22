<?php

declare(strict_types=1);

namespace ZanHosting\ZanWebAuthn\_enum;

enum UserVer: int
{
    case DISCOURAGED = 0;
    case PREFERRED = 1;
    case REQUIRED = 2;
}
