<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Active Directory sign-in. `auth_provider` is `ldap` for these accounts, and
 * they are matched on the directory's own id, which survives a rename.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table) {
            $table->string('directory_id', 64)->nullable()->unique()->after('oidc_status');
            // Set when the sync disabled the account, so it can tell its own
            // decision from an administrator's.
            $table->timestamp('directory_disabled_at')->nullable()->after('directory_id');
        });
    }

    public function down(): void
    {
        Schema::table('users', function (Blueprint $table) {
            $table->dropUnique(['directory_id']);
            $table->dropColumn(['directory_id', 'directory_disabled_at']);
        });
    }
};
