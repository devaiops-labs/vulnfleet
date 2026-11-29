import { Global, Module } from '@nestjs/common';
import { TokenCipherService } from './token-cipher.js';

@Global()
@Module({
  providers: [TokenCipherService],
  exports: [TokenCipherService],
})
export class CryptoModule {}
