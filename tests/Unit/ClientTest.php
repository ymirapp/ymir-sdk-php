<?php

declare(strict_types=1);

/*
 * This file is part of Ymir PHP SDK.
 *
 * (c) Carl Alexander <support@ymirapp.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Ymir\Sdk\Tests\Unit;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\ClientInterface as GuzzleClientInterface;
use GuzzleHttp\Exception\ClientException as GuzzleClientException;
use GuzzleHttp\Exception\ServerException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Promise\Promise;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use Illuminate\Support\Arr;
use Illuminate\Support\Collection;
use Psr\Http\Message\RequestInterface;
use Ymir\Sdk\Client;
use Ymir\Sdk\Exception\ClientException;
use Ymir\Sdk\Exception\UnexpectedApiResponseException;
use Ymir\Sdk\Tests\Mock\FunctionMockTrait;

class ClientTest extends TestCase
{
    use FunctionMockTrait;

    public static function assetSigningErrors(): array
    {
        return [
            'server error' => [503, ServerException::class, 'Signing service unavailable'],
            'rate limit' => [429, ClientException::class, 'Too many signing requests'],
        ];
    }

    public static function invalidProviderUpdates(): array
    {
        return [
            'no concerns' => [[], []],
            'empty concerns' => [[[], ''], []],
            'zero name' => [[null, '0'], []],
            'partial credentials' => [[['key' => 'key']], ['credentials' => ['key' => 'key']]],
            'customer external ID' => [[['role_arn' => 'role', 'external_id' => 'invalid']], ['credentials' => ['role_arn' => 'role', 'external_id' => 'invalid']]],
        ];
    }

    public static function providerResponses(): array
    {
        return [
            'pending reader' => [['id' => 42, 'status' => 'pending', 'authentication' => ['method' => null]]],
            'access key with setup' => [['id' => 42, 'status' => 'connected', 'authentication' => [
                'method' => 'access_key',
                'assume_role' => ['ymir_account_id' => '123456789012', 'external_id' => 'server-external-id', 'role_name' => 'ymir-cloud-provider-42'],
            ]]],
            'disconnected role' => [['id' => 42, 'status' => 'disconnected', 'authentication' => ['method' => 'assume_role']]],
        ];
    }

    public static function providerStatuses(): array
    {
        return [
            'default' => [null, ''],
            'pending' => ['pending', '?status=pending'],
            'connected' => ['connected', '?status=connected'],
            'disconnected' => ['disconnected', '?status=disconnected'],
            'encoded' => ['pending&other=value +', '?status=pending%26other%3Dvalue+%2B'],
            'empty supplied filter' => ['', '?status='],
        ];
    }

    public static function providerUpdates(): array
    {
        $accessKey = ['key' => 'key', 'secret' => 'secret'];
        $role = ['role_arn' => 'arn:aws:iam::123456789012:role/ymir-cloud-provider-42'];

        return [
            'name only' => [[null, 'provider-name'], ['name' => 'provider-name']],
            'access key only' => [[$accessKey], ['credentials' => $accessKey]],
            'role only' => [[$role], ['credentials' => $role]],
            'name and access key' => [[$accessKey, 'provider-name'], ['name' => 'provider-name', 'credentials' => $accessKey]],
            'name and role' => [[$role, 'provider-name'], ['name' => 'provider-name', 'credentials' => $role]],
            'empty credentials with name' => [[[], 'name'], ['name' => 'name']],
            'empty name with credentials' => [[$accessKey, ''], ['credentials' => $accessKey]],
        ];
    }

    public static function userAgents(): array
    {
        $version = json_decode(file_get_contents(dirname(__DIR__, 2).'/.release-please-manifest.json'), true)['.'];

        return [
            'SDK alone' => [[], "ymir-sdk-php/{$version}"],
            'one client agent' => [['ymir-cli/2.6.1'], "ymir-cli/2.6.1 ymir-sdk-php/{$version}"],
            'multiple client agents' => [['wrapper/1.0', 'ymir-cli/2.6.1'], "wrapper/1.0 ymir-cli/2.6.1 ymir-sdk-php/{$version}"],
        ];
    }

    public function testAddBastionHost(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                    ->method('send')
                    ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                        $this->assertSame('POST', $request->getMethod());
                        $this->assertSame("base_url/networks/{$networkId}/bastion-host", (string) $request->getUri());

                        return true;
                    }));

        (new Client($httpClient, 'base_url'))->addBastionHost($networkId);
    }

    public function testAddNatGateway(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}/nat", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->addNatGateway($networkId);
    }

    public function testCancelDeployment(): void
    {
        $deploymentId = $this->faker->randomDigitNotNull;
        $httpClient = $this->createMock(GuzzleClientInterface::class);

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($deploymentId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/deployments/{$deploymentId}/cancel", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->cancelDeployment($deploymentId);
    }

    public function testChangeDatabaseServerLockWithLockSetToFalse(): void
    {
        $databaseServerId = $this->faker->randomDigitNotNull;
        $httpClient = $this->createMock(GuzzleClientInterface::class);

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}/lock", (string) $request->getUri());
                       $this->assertFalse(Arr::get(json_decode($request->getBody()->getContents(), true), 'locked'));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->changeDatabaseServerLock($databaseServerId, false);
    }

    public function testChangeDatabaseServerLockWithLockSetToTrue(): void
    {
        $databaseServerId = $this->faker->randomDigitNotNull;
        $httpClient = $this->createMock(GuzzleClientInterface::class);

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}/lock", (string) $request->getUri());
                       $this->assertTrue(Arr::get(json_decode($request->getBody()->getContents(), true), 'locked'));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->changeDatabaseServerLock($databaseServerId, true);
    }

    public function testChangeDnsRecord(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $zoneId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($zoneId) {
                       $this->assertSame('PUT', $request->getMethod());
                       $this->assertSame("base_url/zones/{$zoneId}/records", (string) $request->getUri());
                       $this->assertEquals(['name' => 'name', 'type' => 'type', 'value' => 'value'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->changeDnsRecord($zoneId, 'type', 'name', 'value');
    }

    public function testChangeEnvironmentVariablesWithOverwriteSetToFalse(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($environment, $projectId) {
                       $this->assertSame('PUT', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/variables", (string) $request->getUri());
                       $this->assertEquals(['variables' => ['name' => 'value'], 'overwrite' => false], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->changeEnvironmentVariables($projectId, $environment, ['name' => 'value'], false);
    }

    public function testChangeEnvironmentVariablesWithOverwriteSetToTrue(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($environment, $projectId) {
                       $this->assertSame('PUT', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/variables", (string) $request->getUri());
                       $this->assertEquals(['variables' => ['name' => 'value'], 'overwrite' => true], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->changeEnvironmentVariables($projectId, $environment, ['name' => 'value'], true);
    }

    public function testChangeSecret(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
            ->method('send')
            ->with($this->callback(function (RequestInterface $request) use ($environment, $projectId) {
                $this->assertSame('PUT', $request->getMethod());
                $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/secrets", (string) $request->getUri());
                $this->assertEquals(['name' => 'name', 'value' => 'value'], json_decode($request->getBody()->getContents(), true));

                return true;
            }));

        (new Client($httpClient, 'base_url'))->changeSecret($projectId, $environment, 'name', 'value');
    }

    public function testCreateCache(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}/caches", (string) $request->getUri());
                       $this->assertEquals(['name' => 'name', 'engine' => 'engine', 'type' => 'type'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createCache($networkId, 'name', 'engine', 'type');
    }

    public function testCreateCertificate(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
            ->method('send')
            ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                $this->assertSame('POST', $request->getMethod());
                $this->assertSame("base_url/providers/{$providerId}/certificates", (string) $request->getUri());
                $this->assertEquals(['domains' => ['domain'], 'region' => 'region'], json_decode($request->getBody()->getContents(), true));

                return true;
            }));

        (new Client($httpClient, 'base_url'))->createCertificate($providerId, ['domain'], 'region');
    }

    public function testCreateDatabase(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}/databases", (string) $request->getUri());
                       $this->assertEquals(['name' => 'database-name'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createDatabase($databaseServerId, 'database-name');
    }

    public function testCreateDatabaseServerWithAuroraMySql(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}/database-servers", (string) $request->getUri());
                       $this->assertEquals(['engine' => 'mysql', 'name' => 'database-server-name', 'type' => 'aurora-mysql'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createDatabaseServer($networkId, 'mysql', 'database-server-name', 'aurora-mysql');
    }

    public function testCreateDatabaseServerWithAuroraPostgreSql(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}/database-servers", (string) $request->getUri());
                       $this->assertEquals(['engine' => 'postgresql', 'name' => 'database-server-name', 'type' => 'aurora-postgresql'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createDatabaseServer($networkId, 'postgresql', 'database-server-name', 'aurora-postgresql');
    }

    public function testCreateDatabaseServerWithMySql(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}/database-servers", (string) $request->getUri());
                       $this->assertEquals(['engine' => 'mysql', 'name' => 'database-server-name', 'type' => 'database-server-type', 'publicly_accessible' => true, 'storage' => 42], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createDatabaseServer($networkId, 'mysql', 'database-server-name', 'database-server-type', true, 42);
    }

    public function testCreateDatabaseServerWithPostgreSql(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}/database-servers", (string) $request->getUri());
                       $this->assertEquals(['engine' => 'postgresql', 'name' => 'database-server-name', 'type' => 'db.t3.micro', 'publicly_accessible' => true, 'storage' => 42], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createDatabaseServer($networkId, 'postgresql', 'database-server-name', 'db.t3.micro', true, 42);
    }

    public function testCreateDatabaseServerWithUnsupportedEngineAndType(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}/database-servers", (string) $request->getUri());
                       $this->assertEquals(['engine' => 'postgres', 'name' => 'database-server-name', 'type' => 'rds'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createDatabaseServer($networkId, 'postgres', 'database-server-name', 'rds');
    }

    public function testCreateDatabaseUser(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}/users", (string) $request->getUri());
                       $this->assertEquals(['username' => 'database-username', 'databases' => ['database-name']], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createDatabaseUser($databaseServerId, 'database-username', ['database-name']);
    }

    public function testCreateDeployment(): void
    {
        $assetsHash = $this->faker->sha256;
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($assetsHash, $projectId, $environment) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/deployments", (string) $request->getUri());
                       $this->assertEquals(['configuration' => ['configuration'], 'assets_hash' => $assetsHash], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createDeployment($projectId, $environment, ['configuration'], $assetsHash);
    }

    public function testCreateDnsZone(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}/zones", (string) $request->getUri());
                       $this->assertEquals(['domain_name' => 'domain'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createDnsZone($providerId, 'domain');
    }

    public function testCreateEmailIdentityWithDomainName(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $identity = $this->faker->domainName;
        $providerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($identity, $providerId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}/email-identities", (string) $request->getUri());
                       $this->assertEquals(['domain' => $identity, 'region' => 'region'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createEmailIdentity($providerId, $identity, 'region');
    }

    public function testCreateEmailIdentityWithEmailAddress(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $identity = $this->faker->email;
        $providerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($identity, $providerId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}/email-identities", (string) $request->getUri());
                       $this->assertEquals(['email' => $identity, 'region' => 'region'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createEmailIdentity($providerId, $identity, 'region');
    }

    public function testCreateEnvironment(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($projectId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments", (string) $request->getUri());
                       $this->assertEquals(['name' => 'environment-name'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createEnvironment($projectId, 'environment-name');
    }

    public function testCreateInvocation(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;
        $environment = $this->faker->slug;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($projectId, $environment) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/invocations", (string) $request->getUri());
                       $this->assertEquals(['payload' => ['payload']], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createInvocation($projectId, $environment, ['payload']);
    }

    public function testCreateNetwork(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}/networks", (string) $request->getUri());
                       $this->assertEquals(['name' => 'network-name', 'region' => 'region'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createNetwork($providerId, 'network-name', 'region');
    }

    public function testCreateProject(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}/projects", (string) $request->getUri());
                       $this->assertEquals(['name' => 'project-name', 'region' => 'region', 'environments' => []], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createProject($providerId, 'project-name', 'region');
    }

    public function testCreateProvider(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $provider = ['id' => 42, 'name' => 'provider-name', 'status' => 'pending', 'authentication' => [
            'method' => null,
            'assume_role' => ['ymir_account_id' => '123456789012', 'external_id' => 'server-external-id', 'role_name' => 'ymir-cloud-provider-42'],
        ]];
        $teamId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($teamId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/teams/{$teamId}/providers", (string) $request->getUri());
                       $this->assertEquals(['name' => 'provider-name'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }))
                   ->willReturn(new Response(201, [], json_encode($provider)));

        $this->assertSame($provider, (new Client($httpClient, 'base_url'))->createProvider($teamId, 'provider-name')->all());
    }

    public function testCreateRedeployment(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;
        $environment = $this->faker->slug;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($projectId, $environment) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/redeployments", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createRedeployment($projectId, $environment);
    }

    public function testCreateRollback(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $deploymentId = $this->faker->randomDigitNotNull;
        $projectId = $this->faker->randomDigitNotNull;
        $environment = $this->faker->slug;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($deploymentId, $projectId, $environment) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/rollbacks", (string) $request->getUri());
                       $this->assertEquals(['deployment' => $deploymentId], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createRollback($projectId, $environment, $deploymentId);
    }

    public function testCreateTeam(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame('base_url/teams', (string) $request->getUri());
                       $this->assertEquals(['name' => 'team-name'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->createTeam('team-name');
    }

    public function testDeleteCache(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $cacheId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($cacheId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/caches/{$cacheId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteCache($cacheId);
    }

    public function testDeleteCertificate(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $certificateId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($certificateId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/certificates/{$certificateId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteCertificate($certificateId);
    }

    public function testDeleteDatabase(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;
        $databaseName = $this->faker->slug;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseName, $databaseServerId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}/databases/{$databaseName}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteDatabase($databaseServerId, $databaseName);
    }

    public function testDeleteDatabaseServer(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteDatabaseServer($databaseServerId);
    }

    public function testDeleteDatabaseUser(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;
        $databaseUserId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId, $databaseUserId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}/users/{$databaseUserId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteDatabaseUser($databaseServerId, $databaseUserId);
    }

    public function testDeleteDnsRecord(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $dnsRecordId = $this->faker->randomDigitNotNull;
        $zoneId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($dnsRecordId, $zoneId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/zones/{$zoneId}/records/{$dnsRecordId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteDnsRecord($zoneId, $dnsRecordId);
    }

    public function testDeleteDnsZone(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $zoneId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($zoneId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/zones/{$zoneId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteDnsZone($zoneId);
    }

    public function testDeleteEmailIdentity(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $emailIdentityId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($emailIdentityId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/email-identities/{$emailIdentityId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteEmailIdentity($emailIdentityId);
    }

    public function testDeleteEnvironmentWithDeleteResourcesSetToFalse(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;
        $environment = $this->faker->slug;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($projectId, $environment) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}", (string) $request->getUri());
                       $this->assertEquals(['delete_resources' => false], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteEnvironment($projectId, $environment, false);
    }

    public function testDeleteEnvironmentWithDeleteResourcesSetToTrue(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;
        $environment = $this->faker->slug;

        $httpClient->expects($this->once())
            ->method('send')
            ->with($this->callback(function (RequestInterface $request) use ($projectId, $environment) {
                $this->assertSame('DELETE', $request->getMethod());
                $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}", (string) $request->getUri());
                $this->assertEquals(['delete_resources' => true], json_decode($request->getBody()->getContents(), true));

                return true;
            }));

        (new Client($httpClient, 'base_url'))->deleteEnvironment($projectId, $environment, true);
    }

    public function testDeleteNetwork(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteNetwork($networkId);
    }

    public function testDeleteProjectWithDeleteResourcesSetToFalse(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($projectId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}", (string) $request->getUri());
                       $this->assertEquals(['delete_resources' => false], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteProject($projectId, false);
    }

    public function testDeleteProjectWithDeleteResourcesSetToTrue(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($projectId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}", (string) $request->getUri());
                       $this->assertEquals(['delete_resources' => true], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteProject($projectId, true);
    }

    public function testDeleteProvider(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteProvider($providerId);
    }

    public function testDeleteSecret(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $secretId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($secretId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/secrets/{$secretId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->deleteSecret($secretId);
    }

    public function testGetAccessTokenReturnsAccessTokenWithAuthenticationCode(): void
    {
        $gethostname = $this->getFunctionMock($this->getNamespace(Client::class), 'gethostname');
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $response = new Response(200, [], json_encode(['access_token' => 'access_token']));

        $gethostname->expects($this->once())
            ->willReturn('hostname');

        $httpClient->expects($this->once())
            ->method('send')
            ->with($this->callback(function (RequestInterface $request) {
                $this->assertSame('POST', $request->getMethod());
                $this->assertSame('base_url/token', (string) $request->getUri());
                $this->assertEquals(['host' => 'hostname', 'email' => 'email', 'password' => 'password', 'authentication_code' => 'code'], json_decode($request->getBody()->getContents(), true));

                return true;
            }))
            ->willReturn($response);

        $this->assertSame('access_token', (new Client($httpClient, 'base_url'))->getAccessToken('email', 'password', 'code'));
    }

    public function testGetAccessTokenReturnsAccessTokenWithoutAuthenticationCode(): void
    {
        $gethostname = $this->getFunctionMock($this->getNamespace(Client::class), 'gethostname');
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $response = new Response(200, [], json_encode(['access_token' => 'access_token']));

        $gethostname->expects($this->once())
                    ->willReturn('hostname');

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame('base_url/token', (string) $request->getUri());
                       $this->assertEquals(['host' => 'hostname', 'email' => 'email', 'password' => 'password', 'authentication_code' => null], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }))
                   ->willReturn($response);

        $this->assertSame('access_token', (new Client($httpClient, 'base_url'))->getAccessToken('email', 'password'));
    }

    public function testGetAccessTokenWithMissingAccessCode(): void
    {
        $this->expectException(UnexpectedApiResponseException::class);
        $this->expectExceptionMessage('The Ymir API failed to return an access token');

        $gethostname = $this->getFunctionMock($this->getNamespace(Client::class), 'gethostname');
        $httpClient = $this->createMock(GuzzleClientInterface::class);

        $gethostname->expects($this->once())
                    ->willReturn('hostname');

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame('base_url/token', (string) $request->getUri());
                       $this->assertEquals(['host' => 'hostname', 'email' => 'email', 'password' => 'password', 'authentication_code' => 'code'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getAccessToken('email', 'password', 'code');
    }

    public function testGetActiveTeam(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame('base_url/teams/active', (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getActiveTeam();
    }

    public function testGetArtifactUploadUrlReturnsUploadUrl(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $deploymentId = $this->faker->randomDigitNotNull;
        $response = new Response(200, [], json_encode(['upload_url' => 'upload_url']));

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($deploymentId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/deployments/{$deploymentId}/artifact", (string) $request->getUri());

                       return true;
                   }))
                   ->willReturn($response);

        $this->assertSame('upload_url', (new Client($httpClient, 'base_url'))->getArtifactUploadUrl($deploymentId));
    }

    public function testGetArtifactUploadUrlWithMissingUploadUrl(): void
    {
        $this->expectException(UnexpectedApiResponseException::class);
        $this->expectExceptionMessage('The Ymir API failed to return the artifact upload URL');

        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $deploymentId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($deploymentId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/deployments/{$deploymentId}/artifact", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getArtifactUploadUrl($deploymentId);
    }

    public function testGetAuthenticatedUser(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame('base_url/user', (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getAuthenticatedUser();
    }

    public function testGetBastionHost(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $bastionHostId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($bastionHostId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/bastion-hosts/{$bastionHostId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getBastionHost($bastionHostId);
    }

    public function testGetCache(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $cacheId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($cacheId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/caches/{$cacheId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getCache($cacheId);
    }

    public function testGetCaches(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $teamId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($teamId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/teams/{$teamId}/caches", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getCaches($teamId);
    }

    public function testGetCacheTypesReturnsCacheTypes(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;
        $response = new Response(200, [], json_encode(['cache_type']));

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}/caches/types", (string) $request->getUri());

                       return true;
                   }))
                   ->willReturn($response);

        $this->assertSame(['cache_type'], (new Client($httpClient, 'base_url'))->getCacheTypes($providerId)->all());
    }

    public function testGetCacheTypesReturnsEmptyCacheTypes(): void
    {
        $this->expectException(UnexpectedApiResponseException::class);
        $this->expectExceptionMessage('The Ymir API failed to return the available cache types');

        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;
        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}/caches/types", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getCacheTypes($providerId);
    }

    public function testGetCertificate(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $certificateId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($certificateId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/certificates/{$certificateId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getCertificate($certificateId);
    }

    public function testGetCertificates(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $teamId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($teamId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/teams/{$teamId}/certificates", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getCertificates($teamId);
    }

    public function testGetDatabases(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}/databases", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getDatabases($databaseServerId);
    }

    public function testGetDatabaseServer(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getDatabaseServer($databaseServerId);
    }

    public function testGetDatabaseServers(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $teamId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($teamId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/teams/{$teamId}/database-servers", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getDatabaseServers($teamId);
    }

    public function testGetDatabaseServerTypesReturnsDatabaseServerTypes(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;
        $response = new Response(200, [], json_encode(['database_server_type']));

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}/database-servers/types", (string) $request->getUri());

                       return true;
                   }))
                   ->willReturn($response);

        $this->assertSame(['database_server_type'], (new Client($httpClient, 'base_url'))->getDatabaseServerTypes($providerId)->all());
    }

    public function testGetDatabaseServerTypesReturnsEmptyDatabaseServerTypes(): void
    {
        $this->expectException(UnexpectedApiResponseException::class);
        $this->expectExceptionMessage('The Ymir API failed to the available types of database servers');

        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;
        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}/database-servers/types", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getDatabaseServerTypes($providerId);
    }

    public function testGetDatabaseUsers(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}/users", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getDatabaseUsers($databaseServerId);
    }

    public function testGetDeployment(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $deploymentId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($deploymentId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/deployments/{$deploymentId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getDeployment($deploymentId);
    }

    public function testGetDeploymentImage(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $deploymentId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($deploymentId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/deployments/{$deploymentId}/image", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getDeploymentImage($deploymentId);
    }

    public function testGetDnsRecords(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $zoneId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($zoneId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/zones/{$zoneId}/records", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getDnsRecords($zoneId);
    }

    public function testGetDnsZone(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $zoneId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($zoneId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/zones/{$zoneId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getDnsZone($zoneId);
    }

    public function testGetDnsZones(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $teamId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($teamId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/teams/{$teamId}/zones", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getDnsZones($teamId);
    }

    public function testGetEmailIdentities(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $teamId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($teamId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/teams/{$teamId}/email-identities", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getEmailIdentities($teamId);
    }

    public function testGetEmailIdentity(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $identityId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($identityId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/email-identities/{$identityId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getEmailIdentity($identityId);
    }

    public function testGetEnvironment(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($environment, $projectId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getEnvironment($projectId, $environment);
    }

    public function testGetEnvironmentLogsWithOrder(): void
    {
        $environment = $this->faker->slug;
        $function = $this->faker->slug;
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $order = 'desc';
        $projectId = $this->faker->randomDigitNotNull;
        $since = $this->faker->numberBetween();

        $httpClient->expects($this->once())
            ->method('send')
            ->with($this->callback(function (RequestInterface $request) use ($environment, $function, $order, $projectId, $since) {
                $this->assertSame('GET', $request->getMethod());
                $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/logs?function={$function}&since={$since}&order={$order}", (string) $request->getUri());

                return true;
            }));

        (new Client($httpClient, 'base_url'))->getEnvironmentLogs($projectId, $environment, $function, $since, $order);
    }

    public function testGetEnvironmentLogsWithoutOrder(): void
    {
        $environment = $this->faker->slug;
        $function = $this->faker->slug;
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;
        $since = $this->faker->numberBetween();

        $httpClient->expects($this->once())
            ->method('send')
            ->with($this->callback(function (RequestInterface $request) use ($environment, $function, $projectId, $since) {
                $this->assertSame('GET', $request->getMethod());
                $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/logs?function={$function}&since={$since}", (string) $request->getUri());

                return true;
            }));

        (new Client($httpClient, 'base_url'))->getEnvironmentLogs($projectId, $environment, $function, $since);
    }

    public function testGetEnvironmentMetrics(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($environment, $projectId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/metrics?period=7d", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getEnvironmentMetrics($projectId, $environment, '7d');
    }

    public function testGetEnvironments(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($projectId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getEnvironments($projectId);
    }

    public function testGetEnvironmentVariables(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($environment, $projectId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/variables", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getEnvironmentVariables($projectId, $environment);
    }

    public function testGetInvocation(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $invocationId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($invocationId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/invocations/{$invocationId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getInvocation($invocationId);
    }

    public function testGetNetwork(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getNetwork($networkId);
    }

    public function testGetNetworks(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $teamId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($teamId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/teams/{$teamId}/networks", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getNetworks($teamId);
    }

    public function testGetProject(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($projectId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getProject($projectId);
    }

    public function testGetProjects(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $teamId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($teamId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/teams/{$teamId}/projects", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getProjects($teamId);
    }

    /**
     * @dataProvider providerResponses
     */
    public function testGetProvider(array $provider): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}", (string) $request->getUri());
                       $this->assertSame('', (string) $request->getBody());

                       return true;
                   }))
                   ->willReturn(new Response(200, [], json_encode($provider)));

        $this->assertSame($provider, (new Client($httpClient, 'base_url'))->getProvider($providerId)->all());
    }

    /**
     * @dataProvider providerStatuses
     */
    public function testGetProviders(?string $status, string $query): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $teamId = $this->faker->randomDigitNotNull;
        $providers = [
            ['id' => 1, 'status' => 'pending', 'authentication' => ['method' => null]],
            ['id' => 2, 'status' => 'connected', 'authentication' => ['method' => 'access_key']],
            ['id' => 3, 'status' => 'disconnected', 'authentication' => ['method' => 'assume_role']],
        ];

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($teamId, $query) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/teams/{$teamId}/providers".$query, (string) $request->getUri());
                       $this->assertSame('', (string) $request->getBody());

                       return true;
                   }))
                   ->willReturn(new Response(200, [], json_encode($providers)));

        $client = new Client($httpClient, 'base_url');
        $response = null === $status ? $client->getProviders($teamId) : $client->getProviders($teamId, $status);

        $this->assertSame($providers, $response->all());
    }

    public function testGetRegions(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}/regions", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getRegions($providerId);
    }

    public function testGetSecrets(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($environment, $projectId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/secrets", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getSecrets($projectId, $environment);
    }

    public function testGetSignedAssetRequestsPreservesPathsAcrossChunks(): void
    {
        $requests = $this->signAssetsInTwoChunks(new Response(200, [], '{"42":{"command":"copy"}}'));

        $this->assertCount(501, $requests);
        $this->assertSame(['command' => 'store'], $requests->get('1.css'));
        $this->assertSame(['command' => 'copy'], $requests->get('42'));
    }

    public function testGetSignedAssetRequestsPreservesTheFirstErrorWhenChunksFailOutOfOrder(): void
    {
        $second = new Promise();
        $first = new Promise(function () use (&$first, $second): void {
            $second->resolve(new Response(429, [], '{"message":"Too many signing requests"}'));
            $first->resolve(new Response(503));
        });
        $handler = MockHandler::createWithMiddleware([$first, $second]);
        $client = new Client(new GuzzleClient(['handler' => $handler]));

        $this->expectException(ClientException::class);
        $this->expectExceptionCode(429);
        $this->expectExceptionMessageMatches('/^Too many signing requests$/');

        $client->getSignedAssetRequests(42, array_fill(0, 501, ['path' => 'style.css', 'hash' => 'abc']));
    }

    /**
     * @dataProvider assetSigningErrors
     */
    public function testGetSignedAssetRequestsThrowsWhenTheSecondChunkFails(int $status, string $exception, string $message): void
    {
        $this->expectException($exception);
        $this->expectExceptionCode($status);
        $this->expectExceptionMessage($message);

        $this->signAssetsInTwoChunks(new Response($status, [], json_encode(['message' => $message])));
    }

    public function testGetSignedUploadRequestsReturnsNoSignedUploadRequests(): void
    {
        $this->expectException(UnexpectedApiResponseException::class);
        $this->expectExceptionMessage('The Ymir API failed to return the signed upload requests');

        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($environment, $projectId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/signed-uploads", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getSignedUploadRequests($projectId, $environment, ['uploads_file'])->all();
    }

    public function testGetSignedUploadRequestsReturnsSignedUploadRequests(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;
        $response = new Response(200, [], json_encode(['signed_upload_request']));

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($environment, $projectId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/signed-uploads", (string) $request->getUri());
                       $this->assertEquals(['uploads' => ['uploads_file']], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }))
                   ->willReturn($response);

        $this->assertSame(['signed_upload_request'], (new Client($httpClient, 'base_url'))->getSignedUploadRequests($projectId, $environment, ['uploads_file'])->all());
    }

    public function testGetTeam(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $teamId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($teamId) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame("base_url/teams/{$teamId}", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getTeam($teamId);
    }

    public function testGetTeams(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) {
                       $this->assertSame('GET', $request->getMethod());
                       $this->assertSame('base_url/teams', (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->getTeams();
    }

    public function testImportDnsRecords(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $zoneId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($zoneId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/zones/{$zoneId}/import-records", (string) $request->getUri());
                       $this->assertEquals(['subdomains' => ['subdomain']], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->importDnsRecords($zoneId, ['subdomain']);
    }

    public function testInvalidateCache(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $environment = $this->faker->slug;
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($environment, $projectId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/environments/{$environment}/invalidate-cache", (string) $request->getUri());
                       $this->assertEquals(['paths' => ['path']], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->invalidateCache($projectId, $environment, ['path']);
    }

    public function testRemoveBastionHost(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}/bastion-host", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->removeBastionHost($networkId);
    }

    public function testRemoveNatGateway(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $networkId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($networkId) {
                       $this->assertSame('DELETE', $request->getMethod());
                       $this->assertSame("base_url/networks/{$networkId}/nat", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->removeNatGateway($networkId);
    }

    public function testRotateDatabaseServerPassword(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}/rotate-password", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->rotateDatabaseServerPassword($databaseServerId);
    }

    public function testRotateDatabaseUserPassword(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;
        $databaseUserId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId, $databaseUserId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}/users/{$databaseUserId}/rotate-password", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->rotateDatabaseUserPassword($databaseServerId, $databaseUserId);
    }

    /**
     * @dataProvider userAgents
     */
    public function testSendsVersionedUserAgent(array $clientAgents, string $expected): void
    {
        $handler = new MockHandler([
            new Response(200, [], '[]'),
            new Response(200, [], '{"style.css":{"command":"store"}}'),
        ]);
        $client = new Client(new GuzzleClient(['handler' => $handler]), 'https://example.com/api', null, $clientAgents);

        $client->getTeams();

        $this->assertSame($expected, $handler->getLastRequest()->getHeaderLine('User-Agent'));

        $client->getSignedAssetRequests(42, [['path' => 'style.css', 'hash' => 'abc']]);

        $this->assertSame($expected, $handler->getLastRequest()->getHeaderLine('User-Agent'));
    }

    public function testStartDeployment(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $deploymentId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($deploymentId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/deployments/{$deploymentId}/start", (string) $request->getUri());

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->startDeployment($deploymentId);
    }

    public function testUpdateCache(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $cacheId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
            ->method('send')
            ->with($this->callback(function (RequestInterface $request) use ($cacheId) {
                $this->assertSame('PUT', $request->getMethod());
                $this->assertSame("base_url/caches/{$cacheId}", (string) $request->getUri());
                $this->assertEquals(['type' => 'cache-type'], json_decode($request->getBody()->getContents(), true));

                return true;
            }));

        (new Client($httpClient, 'base_url'))->updateCache($cacheId, 'cache-type');
    }

    public function testUpdateDatabaseServer(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $databaseServerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($databaseServerId) {
                       $this->assertSame('PUT', $request->getMethod());
                       $this->assertSame("base_url/database-servers/{$databaseServerId}", (string) $request->getUri());
                       $this->assertEquals(['storage' => 42, 'type' => 'database-server-type'], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->updateDatabaseServer($databaseServerId, 42, 'database-server-type');
    }

    /**
     * @dataProvider providerUpdates
     */
    public function testUpdateProvider(array $arguments, array $body): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $providerId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($providerId, $body) {
                       $this->assertSame('PATCH', $request->getMethod());
                       $this->assertSame("base_url/providers/{$providerId}", (string) $request->getUri());
                       $this->assertSame('application/json', $request->getHeaderLine('Content-Type'));
                       $this->assertSame($body, json_decode((string) $request->getBody(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->updateProvider($providerId, ...$arguments);
    }

    public function testUpdateProviderPropagatesServerErrors(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $exception = new ServerException('Unavailable', new Request('PATCH', 'base_url/providers/42'), new Response(503));
        $httpClient->expects($this->once())->method('send')->willThrowException($exception);

        $this->expectExceptionObject($exception);

        (new Client($httpClient, 'base_url'))->updateProvider(42, ['role_arn' => 'arn:aws:iam::123456789012:role/ymir-cloud-provider-42']);
    }

    /**
     * @dataProvider invalidProviderUpdates
     */
    public function testUpdateProviderPropagatesValidationErrors(array $arguments, array $body): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $response = new Response(422, [], json_encode(['message' => 'Invalid update', 'errors' => ['credentials' => ['Invalid credentials']]]));

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($body) {
                       $this->assertSame('PATCH', $request->getMethod());
                       $this->assertSame($body, json_decode((string) $request->getBody(), true));

                       return true;
                   }))
                   ->willThrowException(new GuzzleClientException('Invalid update', new Request('PATCH', 'base_url/providers/42'), $response));

        $this->expectException(ClientException::class);
        $this->expectExceptionCode(422);
        $this->expectExceptionMessage('Invalid credentials');

        (new Client($httpClient, 'base_url'))->updateProvider(42, ...$arguments);
    }

    public function testValidateProjectConfiguration(): void
    {
        $httpClient = $this->createMock(GuzzleClientInterface::class);
        $projectId = $this->faker->randomDigitNotNull;

        $httpClient->expects($this->once())
                   ->method('send')
                   ->with($this->callback(function (RequestInterface $request) use ($projectId) {
                       $this->assertSame('POST', $request->getMethod());
                       $this->assertSame("base_url/projects/{$projectId}/validate-configuration", (string) $request->getUri());
                       $this->assertEquals(['configuration' => ['configuration'], 'environments' => ['environment']], json_decode($request->getBody()->getContents(), true));

                       return true;
                   }));

        (new Client($httpClient, 'base_url'))->validateProjectConfiguration($projectId, ['configuration'], ['environment']);
    }

    public function testVerifiesTlsCertificatesForApiRequests(): void
    {
        $handler = new MockHandler([new Response(200, [], '[]')]);
        $client = new Client(new GuzzleClient(['handler' => $handler]));

        $client->getTeams();

        $this->assertTrue($handler->getLastOptions()['verify']);
    }

    public function testVerifiesTlsCertificatesForAssetSigningRequests(): void
    {
        $handler = new MockHandler([new Response(200, [], '{"style.css":{"command":"store"}}')]);
        $client = new Client(new GuzzleClient(['handler' => $handler]));

        $client->getSignedAssetRequests(42, [['path' => 'style.css', 'hash' => 'abc']]);

        $this->assertTrue($handler->getLastOptions()['verify']);
    }

    private function signAssetsInTwoChunks(Response $secondResponse): Collection
    {
        $assets = [];
        $signedAssets = [];

        for ($i = 1; $i <= 500; ++$i) {
            $assets[] = ['path' => "{$i}.css", 'hash' => 'abc'];
            $signedAssets["{$i}.css"] = ['command' => 'store'];
        }

        $assets[] = ['path' => '42', 'hash' => 'def'];
        $handler = MockHandler::createWithMiddleware([
            new Response(200, [], json_encode($signedAssets)),
            $secondResponse,
        ]);
        $client = new Client(new GuzzleClient(['handler' => $handler]));

        return $client->getSignedAssetRequests(42, $assets);
    }
}
