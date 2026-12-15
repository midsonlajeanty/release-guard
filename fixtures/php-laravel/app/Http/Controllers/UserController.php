<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    private string $apiKey = "changeme";

    public function search(Request $request)
    {
        $users = DB::table('users')->select(DB::raw("id, name WHERE name LIKE '%" . $request->input('q')))->get();

        return response()->json($users);
    }

    public function ping(Request $request)
    {
        $cmd = 'ping -c 1 ' . $request->input('host');

        return shell_exec($cmd);
    }

    public function preferences()
    {
        return unserialize($_COOKIE['x']);
    }

    public function register(Request $request)
    {
        $password = $request->input('password');
        DB::table('users')->insert(['password' => md5($password)]);

        return response()->noContent();
    }

    public function export()
    {
        try {
            DB::table('exports')->insert(['started_at' => now()]);
        } catch (\Exception $e) {}

        throw new \LogicException('Not implemented');
    }
}
